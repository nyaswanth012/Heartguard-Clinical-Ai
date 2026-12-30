"""Unit tests for cryptographic, ML integrity, audit chain, and frontend CSP controls."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from backend.audit import log_audit_event, verify_audit_chain
from backend.config import Settings, get_settings
from backend.database import Base, create_app_engine
from backend.ml.engine import EnsembleEngine, ModelIntegrityError
from backend.ml.train import train_and_save_ensemble
from backend.models import AuditLog
from backend.security import (
    compute_record_mac,
    decrypt_clinical_payload,
    encrypt_clinical_payload,
    hash_password,
    sanitize_csv_cell,
    validate_password_strength,
    verify_password,
    verify_record_mac,
)
from sqlalchemy.orm import sessionmaker


class SecurityPrimitivesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = get_settings()

    def test_bcrypt_prehash_handles_long_passwords_without_truncation(self) -> None:
        pw_a = "A" * 90 + "!Strong1"
        pw_b = "A" * 90 + "!Strong2"
        hashed = hash_password(pw_a, rounds=4)
        self.assertTrue(verify_password(pw_a, hashed))
        self.assertFalse(verify_password(pw_b, hashed))
        self.assertFalse(verify_password("wrong", hashed))

    def test_password_policy_enforcement(self) -> None:
        self.assertTrue(validate_password_strength("short"))
        self.assertTrue(validate_password_strength("alllowercase123!"))
        self.assertTrue(validate_password_strength("NoSpecialChar123"))
        self.assertTrue(validate_password_strength("JaneDoe!2026", username="janedoe"))
        self.assertTrue(validate_password_strength("Password123!"))
        self.assertEqual(
            validate_password_strength("C@rdiac-Guard#92", username="janedoe", email="jane@example.com"),
            [],
        )

    def test_per_user_hkdf_encryption_isolation_and_mac(self) -> None:
        payload = {"age": 54, "cholesterol": 240, "resting_blood_pressure": 135}
        token = encrypt_clinical_payload(payload, user_id=1, settings=self.settings)
        self.assertNotIn("240", token)
        self.assertEqual(decrypt_clinical_payload(token, user_id=1, settings=self.settings), payload)
        with self.assertRaises(ValueError):
            decrypt_clinical_payload(token, user_id=2, settings=self.settings)

        mac = compute_record_mac(1, token, 62.5, "MODERATE_RISK", "v2", self.settings)
        self.assertTrue(verify_record_mac(1, token, 62.5, "MODERATE_RISK", "v2", mac, self.settings))
        self.assertFalse(verify_record_mac(1, token, 10.0, "LOW_RISK", "v2", mac, self.settings))
        self.assertFalse(verify_record_mac(2, token, 62.5, "MODERATE_RISK", "v2", mac, self.settings))

    def test_csv_formula_injection_sanitization(self) -> None:
        self.assertEqual(sanitize_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0")
        self.assertEqual(sanitize_csv_cell("+1+1"), "'+1+1")
        self.assertEqual(sanitize_csv_cell("-2+3"), "'-2+3")
        self.assertEqual(sanitize_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)")
        self.assertEqual(sanitize_csv_cell("LOW_RISK"), "LOW_RISK")

    def test_production_config_fails_closed_without_secrets(self) -> None:
        cfg = Settings(
            environment="production",
            secret_key="",
            field_encryption_key="",
            model_signing_key="",
            audit_signing_key="",
        )
        with self.assertRaises(RuntimeError):
            cfg.validate_and_resolve_secrets()

    def test_postgres_url_normalizes_to_psycopg2(self) -> None:
        c1 = Settings(database_url="postgres://u:p@host:5432/db")
        c2 = Settings(database_url="postgresql://u:p@host:5432/db")
        c3 = Settings(database_url="postgresql+psycopg2://u:p@host:5432/db")
        self.assertEqual(c1.database_url, "postgresql+psycopg2://u:p@host:5432/db")
        self.assertEqual(c2.database_url, "postgresql+psycopg2://u:p@host:5432/db")
        self.assertEqual(c3.database_url, "postgresql+psycopg2://u:p@host:5432/db")

    def test_ml_artifact_hmac_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            key = "k" * 40
            train_and_save_ensemble(models_dir=out_dir, signing_key=key)
            engine = EnsembleEngine.load(models_dir=out_dir, signing_key=key, require_signature=True)
            self.assertTrue(engine.signature_verified)

            # Wrong key must fail
            with self.assertRaises(ModelIntegrityError):
                EnsembleEngine.load(models_dir=out_dir, signing_key="wrong" * 10, require_signature=True)

            # Tampering artifact JSON must fail
            model_file = out_dir / "heartguard_ensemble.json"
            data = json.loads(model_file.read_text(encoding="utf-8"))
            data["model_version"] = "tampered"
            model_file.write_text(json.dumps(data), encoding="utf-8")
            with self.assertRaises(ModelIntegrityError):
                EnsembleEngine.load(models_dir=out_dir, signing_key=key, require_signature=True)

    def test_audit_chain_detects_tampering(self) -> None:
        engine = create_app_engine("sqlite:///:memory:")
        Base.metadata.create_all(bind=engine)
        Session = sessionmaker(bind=engine)
        with Session() as db:
            log_audit_event(db, action="auth.login", actor_username="alice", settings=self.settings)
            log_audit_event(db, action="assessment.created", actor_username="alice", settings=self.settings)
            res = verify_audit_chain(db, self.settings)
            self.assertTrue(res["valid"])
            self.assertEqual(res["checked_entries"], 2)

            # Tamper with first audit entry directly in DB
            first = db.get(AuditLog, 1)
            assert first is not None
            first.action = "tampered.action"
            db.commit()

            tampered = verify_audit_chain(db, self.settings)
            self.assertFalse(tampered["valid"])
            self.assertEqual(tampered["broken_at_id"], 1)

    def test_frontend_strict_csp_and_xss_hygiene(self) -> None:
        root = Path(__file__).resolve().parent.parent / "frontend"
        html = (root / "index.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE))
        self.assertIsNone(re.search(r"\sstyle\s*=", html, re.IGNORECASE))
        self.assertNotIn("https://", html)
        self.assertNotIn("http://", html)

        for js_file in (root / "js").glob("*.js"):
            code = js_file.read_text(encoding="utf-8")
            # Strip JS comments before scanning for dangerous DOM sinks
            stripped = re.sub(r"/\*[\s\S]*?\*/", "", code)
            stripped = re.sub(r"//.*", "", stripped)
            self.assertNotIn("innerHTML", stripped, f"Unsafe innerHTML found in {js_file.name}")
            self.assertNotIn("outerHTML", stripped, f"Unsafe outerHTML found in {js_file.name}")
            self.assertNotIn("document.write", stripped, f"Unsafe document.write found in {js_file.name}")
            self.assertNotIn("eval(", stripped, f"Unsafe eval found in {js_file.name}")


if __name__ == "__main__":
    unittest.main()
