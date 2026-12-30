"""HMAC-verified, pickle-free ML ensemble inference engine."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np

from backend.config import Settings, get_settings
from backend.ml.train import apply_scaler, predict_prob_model
from backend.security import constant_time_equals, verify_hmac_sha256

MAX_ARTIFACT_BYTES = 10 * 1024 * 1024  # 10 MB DoS cap
EXPECTED_MODELS = (
    "logistic_regression",
    "gaussian_nb",
    "knn",
    "decision_tree",
    "rbf_svm",
    "mlp",
)

DISPLAY_LABELS = {
    "logistic_regression": "Logistic Regression",
    "gaussian_nb": "Gaussian Naive Bayes",
    "knn": "K-Nearest Neighbors",
    "decision_tree": "Decision Tree",
    "rbf_svm": "RBF Kernel Classifier",
    "mlp": "Neural Network (MLP)",
}


class ModelIntegrityError(RuntimeError):
    """Raised when the ML artifact is missing, tampered with, or unsigned."""


class EnsembleEngine:
    def __init__(self, artifact: dict[str, Any], signature_verified: bool, artifact_sha256: str) -> None:
        self._artifact = artifact
        self.model_version: str = str(artifact["model_version"])
        self.scaler: dict[str, list[float]] = artifact["scaler"]
        self.models: dict[str, dict[str, Any]] = artifact["models"]
        self.metrics: dict[str, Any] = artifact.get("metrics", {})
        self.dataset_info: dict[str, Any] = artifact.get("dataset", {})
        self.trained_at: str = str(artifact.get("trained_at", ""))
        self.algorithm: str = str(artifact.get("algorithm", ""))
        self.signature_verified = signature_verified
        self.artifact_sha256 = artifact_sha256

    @classmethod
    def load(
        cls,
        models_dir: Path | None = None,
        signing_key: str | None = None,
        require_signature: bool | None = None,
    ) -> EnsembleEngine:
        settings: Settings = get_settings()
        base_dir = models_dir or settings.models_dir
        key = signing_key if signing_key is not None else settings.model_signing_key
        must_verify = (
            require_signature if require_signature is not None else settings.require_model_signature
        )

        model_path = base_dir / "heartguard_ensemble.json"
        sig_path = base_dir / "heartguard_ensemble.sig"

        if not model_path.exists():
            raise ModelIntegrityError(f"Model artifact not found: {model_path}")

        raw_bytes = model_path.read_bytes()
        if len(raw_bytes) > MAX_ARTIFACT_BYTES:
            raise ModelIntegrityError("Model artifact exceeds maximum allowed size.")

        actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        sig_verified = False

        if sig_path.exists():
            try:
                manifest = json.loads(sig_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ModelIntegrityError("Model signature manifest is corrupted.") from exc

            expected_sha = str(manifest.get("sha256", ""))
            signature = str(manifest.get("signature", ""))
            if not constant_time_equals(actual_sha256, expected_sha):
                raise ModelIntegrityError("Model artifact SHA-256 mismatch (file was modified).")
            if not verify_hmac_sha256(raw_bytes, signature, key):
                raise ModelIntegrityError("Model artifact HMAC signature verification failed.")
            sig_verified = True
        elif must_verify:
            raise ModelIntegrityError("Missing HMAC signature manifest for ML model artifact.")

        try:
            artifact = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ModelIntegrityError("Model artifact is not valid JSON.") from exc

        for required_key in ("model_version", "scaler", "models"):
            if required_key not in artifact:
                raise ModelIntegrityError(f"Model artifact missing key: {required_key}")

        missing_models = [m for m in EXPECTED_MODELS if m not in artifact["models"]]
        if missing_models:
            raise ModelIntegrityError(f"Model artifact missing models: {missing_models}")

        return cls(artifact=artifact, signature_verified=sig_verified, artifact_sha256=actual_sha256)

    def predict(self, feature_vector: list[float]) -> dict[str, Any]:
        if len(feature_vector) != 13:
            raise ValueError("Expected exactly 13 clinical features.")
        x_raw = np.asarray([feature_vector], dtype=np.float64)
        if not np.all(np.isfinite(x_raw)):
            raise ValueError("Feature vector contains non-finite values.")
        x_scaled = apply_scaler(x_raw, self.scaler)

        per_model: dict[str, dict[str, Any]] = {}
        probs: list[float] = []
        votes = 0

        for name in EXPECTED_MODELS:
            prob = float(np.clip(predict_prob_model(name, self.models[name], x_scaled), 0.0, 1.0))
            vote = 1 if prob >= 0.5 else 0
            votes += vote
            probs.append(prob)
            per_model[name] = {
                "label": DISPLAY_LABELS.get(name, name),
                "probability": round(prob * 100.0, 1),
                "prediction": vote,
            }

        risk_pct = round(float(np.mean(probs)) * 100.0, 1)
        if risk_pct < 35.0:
            risk_level = "LOW_RISK"
            diagnosis = "Low Estimated Heart Disease Risk"
        elif risk_pct < 65.0:
            risk_level = "MODERATE_RISK"
            diagnosis = "Moderate Estimated Heart Disease Risk"
        else:
            risk_level = "HIGH_RISK"
            diagnosis = "Elevated Estimated Heart Disease Risk"

        return {
            "risk_percentage": risk_pct,
            "risk_level": risk_level,
            "diagnosis": diagnosis,
            "disease_votes": votes,
            "total_models": len(EXPECTED_MODELS),
            "model_version": self.model_version,
            "model_breakdown": per_model,
        }

    def metadata(self) -> dict[str, Any]:
        return {
            "model_version": self.model_version,
            "algorithm": self.algorithm,
            "trained_at": self.trained_at,
            "signature_verified": self.signature_verified,
            "artifact_sha256": self.artifact_sha256,
            "dataset": self.dataset_info,
            "metrics": self.metrics,
            "models": [DISPLAY_LABELS.get(m, m) for m in EXPECTED_MODELS],
        }


_engine_instance: EnsembleEngine | None = None


def get_ml_engine() -> EnsembleEngine:
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = EnsembleEngine.load()
    return _engine_instance


def reset_ml_engine_cache() -> None:
    global _engine_instance
    _engine_instance = None
