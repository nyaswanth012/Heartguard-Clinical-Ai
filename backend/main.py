"""HeartGuard v2 — FastAPI application entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select

from backend.audit import log_audit_event
from backend.config import get_settings
from backend.database import (
    check_db_health,
    create_all_tables,
    get_session_factory,
    init_db_engine,
)
from backend.middleware import SecurityMiddleware
from backend.ml.engine import ModelIntegrityError, get_ml_engine, reset_ml_engine_cache
from backend.ml.train import train_and_save_ensemble
from backend.models import User
from backend.routers import admin, assessments, auth
from backend.security import hash_password, validate_password_strength

logger = logging.getLogger("heartguard")


def _bootstrap_admin_if_configured() -> None:
    """Optionally create the first admin account strictly from env vars."""
    settings = get_settings()
    if not (
        settings.bootstrap_admin_username
        and settings.bootstrap_admin_email
        and settings.bootstrap_admin_password
    ):
        return

    db = get_session_factory()()
    try:
        admin_exists = db.execute(
            select(func.count(User.id)).where(User.role == "admin")
        ).scalar_one()
        if admin_exists > 0:
            return
        username = settings.bootstrap_admin_username.strip().lower()
        email = settings.bootstrap_admin_email.strip().lower()
        password = settings.bootstrap_admin_password
        errors = validate_password_strength(password, username=username, email=email)
        if errors:
            raise RuntimeError("BOOTSTRAP_ADMIN_PASSWORD failed policy: " + " ".join(errors))
        user = User(
            username=username,
            email=email,
            full_name="System Administrator",
            password_hash=hash_password(password),
            role="admin",
            is_active=True,
        )
        db.add(user)
        db.flush()
        log_audit_event(
            db,
            action="admin.bootstrap_created",
            outcome="success",
            actor_username="system",
            target_type="user",
            target_id=str(user.id),
            commit=False,
            settings=settings,
        )
        db.commit()
        logger.info("Bootstrapped initial admin user '%s'", username)
    finally:
        db.close()


def _ensure_ml_artifact_ready() -> None:
    settings = get_settings()
    reset_ml_engine_cache()
    try:
        engine = get_ml_engine()
        logger.info(
            "Loaded ML ensemble %s (signature_verified=%s)",
            engine.model_version,
            engine.signature_verified,
        )
    except ModelIntegrityError as exc:
        model_path = settings.models_dir / "heartguard_ensemble.json"
        if not settings.is_production and not model_path.exists():
            logger.warning("ML artifact missing in dev — training signed ensemble now.")
            train_and_save_ensemble()
            reset_ml_engine_cache()
            get_ml_engine()
        else:
            logger.critical("ML integrity check failed: %s", exc)
            raise


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    settings = get_settings()
    init_db_engine(settings.database_url)
    create_all_tables()
    _ensure_ml_artifact_ready()
    _bootstrap_admin_if_configured()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    docs_url = None if settings.is_production else "/api/docs"
    redoc_url = None if settings.is_production else "/api/redoc"
    openapi_url = None if settings.is_production else "/api/openapi.json"

    app = FastAPI(
        title=f"{settings.app_name} API",
        version=settings.app_version,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
        lifespan=lifespan,
    )

    app.add_middleware(SecurityMiddleware)

    # Safe structured error handlers (never leak stack traces or internal SQL)
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        sanitized = []
        for err in exc.errors():
            loc = ".".join(str(p) for p in err.get("loc", []) if p != "body")
            msg = err.get("msg", "Invalid value.")
            sanitized.append(f"{loc}: {msg}" if loc else msg)
        return JSONResponse(
            status_code=422,
            content={"detail": "Validation failed: " + "; ".join(sanitized[:6])},
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = getattr(request.state, "request_id", "")
        logger.exception("Unhandled error (request_id=%s): %s", req_id, exc)
        return JSONResponse(
            status_code=500,
            content={"detail": "An unexpected internal error occurred.", "request_id": req_id},
        )

    # Health check endpoint (no sensitive details)
    @app.get("/health", tags=["system"])
    def health() -> JSONResponse:
        db_ok = check_db_health()
        try:
            ml_ok = get_ml_engine().signature_verified or not settings.require_model_signature
        except Exception:
            ml_ok = False
        healthy = db_ok and ml_ok
        return JSONResponse(
            status_code=200 if healthy else 503,
            content={
                "status": "ok" if healthy else "degraded",
                "database": "up" if db_ok else "down",
                "ml_engine": "verified" if ml_ok else "error",
                "version": settings.app_version,
            },
        )

    # Mount API routers
    app.include_router(auth.router)
    app.include_router(assessments.router)
    app.include_router(admin.router)

    # Serve strict-CSP static frontend
    frontend_dir = settings.frontend_dir
    if (frontend_dir / "css").exists():
        app.mount("/css", StaticFiles(directory=str(frontend_dir / "css")), name="css")
    if (frontend_dir / "js").exists():
        app.mount("/js", StaticFiles(directory=str(frontend_dir / "js")), name="js")

    @app.get("/", include_in_schema=False)
    def serve_index() -> FileResponse:
        return FileResponse(str(frontend_dir / "index.html"))

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> JSONResponse:
        return JSONResponse(status_code=204, content=None)

    return app


app = create_app()
