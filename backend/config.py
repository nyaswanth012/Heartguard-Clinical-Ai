"""Application configuration loaded strictly from environment variables."""

from __future__ import annotations

import base64
import hashlib
import secrets
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Typed, validated runtime configuration."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "HeartGuard"
    app_version: str = "2.0.0"
    environment: Literal["development", "staging", "production", "test"] = "development"

    # Database: PostgreSQL recommended in staging/production; SQLite WAL fallback for local dev
    database_url: str = Field(
        default=f"sqlite:///{(BASE_DIR / 'database' / 'heartguard.db').as_posix()}"
    )

    # Secrets — REQUIRED in staging/production (never use hardcoded static fallbacks)
    secret_key: str = Field(default="")
    field_encryption_key: str = Field(default="")
    model_signing_key: str = Field(default="")
    audit_signing_key: str = Field(default="")

    # Bootstrap admin (optional — created only if no admin user exists yet)
    bootstrap_admin_username: str = Field(default="")
    bootstrap_admin_email: str = Field(default="")
    bootstrap_admin_password: str = Field(default="")

    # Session & cookie settings
    session_cookie_name: str = "hg_session"
    csrf_cookie_name: str = "hg_csrf"
    csrf_header_name: str = "X-CSRF-Token"
    session_ttl_seconds: int = Field(default=3600, ge=300, le=86400)
    session_absolute_ttl_seconds: int = Field(default=86400, ge=600, le=604800)
    cookie_secure: bool | None = None  # Auto-enabled in staging/production

    # Security limits
    max_request_body_bytes: int = Field(default=65536, ge=4096, le=1048576)
    login_rate_limit_max: int = Field(default=5, ge=1, le=50)
    login_rate_limit_window_seconds: int = Field(default=300, ge=30, le=3600)
    account_lockout_threshold: int = Field(default=5, ge=3, le=20)
    account_lockout_seconds: int = Field(default=900, ge=60, le=86400)
    api_rate_limit_max: int = Field(default=120, ge=10, le=1000)
    api_rate_limit_window_seconds: int = Field(default=60, ge=10, le=600)
    register_rate_limit_max: int = Field(default=5, ge=1, le=50)
    register_rate_limit_window_seconds: int = Field(default=600, ge=60, le=3600)
    predict_rate_limit_max: int = Field(default=30, ge=5, le=200)
    predict_rate_limit_window_seconds: int = Field(default=60, ge=10, le=600)

    # Paths
    data_file: Path = Field(default=BASE_DIR / "data" / "heart.csv")
    models_dir: Path = Field(default=BASE_DIR / "models")
    frontend_dir: Path = Field(default=BASE_DIR / "frontend")

    # Feature flags
    allow_registration: bool = True
    require_model_signature: bool = True
    trust_proxy_headers: bool = False  # Enable only behind a trusted reverse proxy

    @field_validator("database_url")
    @classmethod
    def normalize_database_url(cls, v: str) -> str:
        url = v.strip()
        if url.startswith("postgres://"):
            return "postgresql+psycopg2://" + url[len("postgres://") :]
        if url.startswith("postgresql://"):
            return "postgresql+psycopg2://" + url[len("postgresql://") :]
        return url

    @property
    def is_production(self) -> bool:
        return self.environment in ("production", "staging")

    @property
    def effective_cookie_secure(self) -> bool:
        if self.cookie_secure is not None:
            return self.cookie_secure
        return self.is_production

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    def validate_and_resolve_secrets(self) -> None:
        """Enforce strong secrets in production; generate ephemeral/local keys safely in dev."""
        if self.is_production:
            missing = []
            if len(self.secret_key) < 32:
                missing.append("SECRET_KEY (>= 32 chars)")
            if not self.field_encryption_key:
                missing.append("FIELD_ENCRYPTION_KEY (Fernet key)")
            if len(self.model_signing_key) < 32:
                missing.append("MODEL_SIGNING_KEY (>= 32 chars)")
            if len(self.audit_signing_key) < 32:
                missing.append("AUDIT_SIGNING_KEY (>= 32 chars)")
            if missing:
                raise RuntimeError(
                    "Refusing to start in production without strong secrets: "
                    + ", ".join(missing)
                )
            return

        # Development / test fallback: persist a generated local key file ONLY for local dev
        # (gitignored under database/.dev_keys) so sessions & encrypted rows survive dev restarts.
        if self.environment == "test":
            if not self.secret_key:
                self.secret_key = secrets.token_urlsafe(48)
        else:
            dev_key_file = BASE_DIR / "database" / ".dev_secret_key"
            if not self.secret_key:
                dev_key_file.parent.mkdir(parents=True, exist_ok=True)
                if dev_key_file.exists():
                    self.secret_key = dev_key_file.read_text(encoding="utf-8").strip()
                else:
                    self.secret_key = secrets.token_urlsafe(48)
                    dev_key_file.write_text(self.secret_key, encoding="utf-8")

        if not self.field_encryption_key:
            derived = hashlib.sha256(
                f"hg-field-enc:{self.secret_key}".encode("utf-8")
            ).digest()
            self.field_encryption_key = base64.urlsafe_b64encode(derived).decode("ascii")

        if not self.model_signing_key:
            # Stable dev signing key so signed model artifacts match across local runs
            self.model_signing_key = hashlib.sha256(
                b"heartguard-local-dev-model-signing-key-v2"
            ).hexdigest()

        if not self.audit_signing_key:
            self.audit_signing_key = hashlib.sha256(
                f"hg-audit-chain:{self.secret_key}".encode("utf-8")
            ).hexdigest()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings()
    settings.validate_and_resolve_secrets()
    return settings
