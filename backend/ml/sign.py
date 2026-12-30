"""Re-sign the verified ML ensemble artifact with the active MODEL_SIGNING_KEY.

Run this during CI/CD or initial production setup right after setting your
production MODEL_SIGNING_KEY environment variable:

    python -m backend.ml.sign
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from backend.config import get_settings
from backend.ml.engine import EXPECTED_MODELS
from backend.security import compute_hmac_sha256


def sign_existing_artifact() -> dict[str, str]:
    settings = get_settings()
    model_path = settings.models_dir / "heartguard_ensemble.json"
    sig_path = settings.models_dir / "heartguard_ensemble.sig"

    if not model_path.exists():
        raise FileNotFoundError(f"Model artifact not found: {model_path}")

    raw_bytes = model_path.read_bytes()
    artifact = json.loads(raw_bytes.decode("utf-8"))

    for key in ("model_version", "scaler", "models"):
        if key not in artifact:
            raise ValueError(f"Artifact missing required key: {key}")
    missing = [m for m in EXPECTED_MODELS if m not in artifact["models"]]
    if missing:
        raise ValueError(f"Artifact missing expected models: {missing}")

    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()
    signature = compute_hmac_sha256(raw_bytes, settings.model_signing_key)
    manifest = {
        "algorithm": "HMAC-SHA256",
        "model_version": str(artifact["model_version"]),
        "sha256": sha256_hex,
        "signature": signature,
        "signed_at": datetime.now(timezone.utc).isoformat(),
    }
    sig_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"model_version": manifest["model_version"], "sha256": sha256_hex, "sig_path": str(sig_path)}


if __name__ == "__main__":
    result = sign_existing_artifact()
    print(f"[OK] Signed {result['model_version']} (sha256={result['sha256'][:16]}...) -> {result['sig_path']}")
