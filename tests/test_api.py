"""End-to-end FastAPI integration tests covering Auth, CSRF, IDOR, Encryption, Rate Limits, and Admin RBAC."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select

# Configure isolated test environment BEFORE importing app modules
_TMP_DIR = tempfile.TemporaryDirectory()
os.environ["ENVIRONMENT"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{(Path(_TMP_DIR.name) / 'test_hg.db').as_posix()}"
os.environ["SECRET_KEY"] = "test-secret-key-" + "x" * 40
os.environ["AUDIT_SIGNING_KEY"] = "test-audit-key-" + "y" * 40
os.environ["BOOTSTRAP_ADMIN_USERNAME"] = "sysadmin"
os.environ["BOOTSTRAP_ADMIN_EMAIL"] = "sysadmin@example.com"
os.environ["BOOTSTRAP_ADMIN_PASSWORD"] = "Adm1n-Vault!2026"
os.environ["LOGIN_RATE_LIMIT_MAX"] = "20"

from backend.config import get_settings  # noqa: E402
from backend.database import Base, get_engine, get_session_factory, init_db_engine  # noqa: E402
from backend.main import create_app  # noqa: E402
from backend.models import Assessment, AuditLog, UserSession  # noqa: E402
from backend.rate_limit import rate_limiter  # noqa: E402

SAMPLE_CLINICAL = {
    "age": 55,
    "sex": 1,
    "chest_pain_type": 2,
    "resting_blood_pressure": 138,
    "cholesterol": 244,
    "fasting_blood_sugar": 0,
    "resting_ecg": 1,
    "max_heart_rate": 148,
    "exercise_induced_angina": 0,
    "st_depression": 1.4,
    "st_slope": 1,
    "major_vessels": 1,
    "thalassemia": 2,
}


def _csrf(client: TestClient) -> dict[str, str]:
    token = client.cookies.get("hg_csrf", "")
    return {"X-CSRF-Token": token}


class HeartGuardApiTests(unittest.TestCase):
    def setUp(self) -> None:
        get_settings.cache_clear()
        rate_limiter.reset()
        self.db_file = Path(_TMP_DIR.name) / f"{self._testMethodName}.db"
        os.environ["DATABASE_URL"] = f"sqlite:///{self.db_file.as_posix()}"
        get_settings.cache_clear()
        init_db_engine(os.environ["DATABASE_URL"])
        Base.metadata.drop_all(bind=get_engine())
        Base.metadata.create_all(bind=get_engine())
        self.app = create_app()
        self.client_cm = TestClient(self.app)
        self.client = self.client_cm.__enter__()

    def tearDown(self) -> None:
        self.client_cm.__exit__(None, None, None)
        get_engine().dispose()

    def _register(self, client: TestClient, username: str, email: str, password: str) -> dict:
        r = client.post(
            "/api/v1/auth/register",
            json={"username": username, "email": email, "full_name": username.title(), "password": password},
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()

    def test_security_headers_and_health(self) -> None:
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("default-src 'self'", r.headers["content-security-policy"])
        self.assertEqual(r.headers["x-frame-options"], "DENY")
        self.assertEqual(r.headers["x-content-type-options"], "nosniff")

        h = self.client.get("/health")
        self.assertEqual(h.status_code, 200)
        self.assertEqual(h.json()["ml_engine"], "verified")

        api_unauth = self.client.get("/api/v1/assessments")
        self.assertEqual(api_unauth.status_code, 401)
        self.assertIn("no-store", api_unauth.headers.get("cache-control", ""))

    def test_strict_auth_required_across_protected_routes(self) -> None:
        for method, path in [
            ("GET", "/api/v1/auth/me"),
            ("GET", "/api/v1/assessments"),
            ("GET", "/api/v1/assessments/stats"),
            ("GET", "/api/v1/assessments/export"),
            ("GET", "/api/v1/admin/overview"),
            ("GET", "/api/v1/admin/audit-logs"),
        ]:
            r = self.client.request(method, path)
            self.assertEqual(r.status_code, 401, f"{method} {path} should require auth")

    def test_register_blocks_role_injection_and_weak_password(self) -> None:
        r_role = self.client.post(
            "/api/v1/auth/register",
            json={
                "username": "hacker",
                "email": "hacker@example.com",
                "password": "StrongPassword!1",
                "role": "admin",
            },
        )
        self.assertEqual(r_role.status_code, 422)

        r_weak = self.client.post(
            "/api/v1/auth/register",
            json={"username": "weakuser", "email": "w@example.com", "password": "password123"},
        )
        self.assertEqual(r_weak.status_code, 400)

    def test_session_hashed_csrf_enforced_and_logout_revokes(self) -> None:
        self._register(self.client, "alice", "alice@example.com", "Al!ceStrong#99")
        raw_cookie = self.client.cookies.get("hg_session")
        self.assertIsNotNone(raw_cookie)

        # Ensure raw session token is NOT persisted in DB
        with get_session_factory()() as db:
            sess = db.execute(select(UserSession)).scalar_one()
            self.assertNotEqual(sess.token_hash, raw_cookie)
            self.assertEqual(len(sess.token_hash), 64)

        # Missing CSRF header must be rejected
        bad_csrf = self.client.post("/api/v1/assessments", json=SAMPLE_CLINICAL)
        self.assertEqual(bad_csrf.status_code, 403)

        # Forged CSRF header must be rejected
        forged = self.client.post(
            "/api/v1/assessments", json=SAMPLE_CLINICAL, headers={"X-CSRF-Token": "forged-token"}
        )
        self.assertEqual(forged.status_code, 403)

        # Logout with valid CSRF revokes session
        out = self.client.post("/api/v1/auth/logout", headers=_csrf(self.client))
        self.assertEqual(out.status_code, 200)
        self.assertEqual(self.client.get("/api/v1/auth/me").status_code, 401)

    def test_encrypted_assessment_validation_and_idor_isolation(self) -> None:
        with TestClient(self.app) as alice, TestClient(self.app) as bob:
            self._register(alice, "alice", "alice@example.com", "Al!ceStrong#99")
            self._register(bob, "bob", "bob@example.com", "B0bStrong#2026")

            # Strict bounds validation (thal=0 invalid, extra field invalid)
            bad = dict(SAMPLE_CLINICAL, thalassemia=0)
            self.assertEqual(
                alice.post("/api/v1/assessments", json=bad, headers=_csrf(alice)).status_code, 422
            )
            extra = dict(SAMPLE_CLINICAL, unexpected="x")
            self.assertEqual(
                alice.post("/api/v1/assessments", json=extra, headers=_csrf(alice)).status_code, 422
            )

            created = alice.post("/api/v1/assessments", json=SAMPLE_CLINICAL, headers=_csrf(alice))
            self.assertEqual(created.status_code, 201, created.text)
            rec = created.json()
            self.assertTrue(rec["integrity_verified"])
            self.assertEqual(rec["total_models"], 6)
            self.assertEqual(len(rec["model_breakdown"]), 6)

            # Confirm raw clinical values are encrypted in SQLite storage
            with get_session_factory()() as db:
                row = db.get(Assessment, rec["id"])
                assert row is not None
                self.assertNotIn("244", row.encrypted_clinical_data)
                self.assertNotIn("cholesterol", row.encrypted_clinical_data)

            # IDOR checks: Bob must not read, list, export, or delete Alice's record
            self.assertEqual(bob.get(f"/api/v1/assessments/{rec['id']}").status_code, 404)
            self.assertEqual(
                bob.delete(f"/api/v1/assessments/{rec['id']}", headers=_csrf(bob)).status_code, 404
            )
            self.assertEqual(bob.get("/api/v1/assessments").json()["total"], 0)

            csv_resp = alice.get("/api/v1/assessments/export")
            self.assertEqual(csv_resp.status_code, 200)
            self.assertIn("attachment", csv_resp.headers["content-disposition"])
            self.assertIn("244", csv_resp.text)

    def test_account_lockout_and_admin_rbac_and_audit_chain(self) -> None:
        self._register(self.client, "member1", "member1@example.com", "M3mber!Strong9")
        self.client.post("/api/v1/auth/logout", headers=_csrf(self.client))

        # Trigger lockout (default threshold = 5)
        for _ in range(5):
            r = self.client.post(
                "/api/v1/auth/login",
                json={"identifier": "member1", "password": "WrongPassword!1"},
            )
            self.assertEqual(r.status_code, 401)
        locked = self.client.post(
            "/api/v1/auth/login",
            json={"identifier": "member1", "password": "M3mber!Strong9"},
        )
        self.assertEqual(locked.status_code, 423)

        # Regular user cannot access admin console
        with TestClient(self.app) as regular:
            self._register(regular, "regular", "regular@example.com", "Regul@rPass#88")
            self.assertEqual(regular.get("/api/v1/admin/overview").status_code, 403)
            self.assertEqual(regular.get("/api/v1/admin/audit-logs").status_code, 403)

        # Admin can log in, inspect overview, unlock member1, and verify audit chain
        with TestClient(self.app) as admin:
            login_r = admin.post(
                "/api/v1/auth/login",
                json={"identifier": "sysadmin", "password": "Adm1n-Vault!2026"},
            )
            self.assertEqual(login_r.status_code, 200, login_r.text)

            ov = admin.get("/api/v1/admin/overview")
            self.assertEqual(ov.status_code, 200)
            self.assertEqual(ov.json()["users"]["locked"], 1)

            users = admin.get("/api/v1/admin/users?search=member1").json()["items"]
            self.assertEqual(len(users), 1)
            m1_id = users[0]["id"]
            self.assertTrue(users[0]["is_locked"])

            unlock_r = admin.patch(
                f"/api/v1/admin/users/{m1_id}",
                json={"unlock": True},
                headers=_csrf(admin),
            )
            self.assertEqual(unlock_r.status_code, 200)

            # Member1 can log in again after admin unlock
            relogin = self.client.post(
                "/api/v1/auth/login",
                json={"identifier": "member1", "password": "M3mber!Strong9"},
            )
            self.assertEqual(relogin.status_code, 200)

            # Verify audit chain integrity and ensure denied admin access was logged
            verify = admin.get("/api/v1/admin/audit-logs/verify").json()
            self.assertTrue(verify["valid"])
            self.assertGreater(verify["checked_entries"], 8)

            with get_session_factory()() as db:
                denied = db.execute(
                    select(AuditLog).where(AuditLog.action == "security.admin_access_denied")
                ).scalars().all()
                self.assertGreaterEqual(len(denied), 2)

            # Self-disable guard for admin
            me_id = admin.get("/api/v1/auth/me").json()["id"]
            self_dis = admin.patch(
                f"/api/v1/admin/users/{me_id}",
                json={"is_active": False},
                headers=_csrf(admin),
            )
            self.assertEqual(self_dis.status_code, 400)

    def test_password_change_rotates_and_revokes_other_sessions(self) -> None:
        with TestClient(self.app) as dev1, TestClient(self.app) as dev2:
            self._register(dev1, "carol", "carol@example.com", "C@rolPass#2026")
            dev2.post(
                "/api/v1/auth/login",
                json={"identifier": "carol", "password": "C@rolPass#2026"},
            )
            self.assertEqual(len(dev1.get("/api/v1/auth/sessions").json()), 2)

            chg = dev1.post(
                "/api/v1/auth/change-password",
                json={"current_password": "C@rolPass#2026", "new_password": "C@rolNewKey!777"},
                headers=_csrf(dev1),
            )
            self.assertEqual(chg.status_code, 200, chg.text)
            # dev1 stays signed in with fresh rotated session; dev2 is revoked
            self.assertEqual(dev1.get("/api/v1/auth/me").status_code, 200)
            self.assertEqual(dev2.get("/api/v1/auth/me").status_code, 401)
            self.assertEqual(len(dev1.get("/api/v1/auth/sessions").json()), 1)


if __name__ == "__main__":
    unittest.main()
