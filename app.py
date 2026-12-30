"""ASGI entrypoint shim for HeartGuard v2 (FastAPI)."""

from backend.main import app

__all__ = ["app"]
