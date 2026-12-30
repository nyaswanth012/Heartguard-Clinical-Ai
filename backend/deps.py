"""FastAPI authentication, CSRF, and RBAC dependencies."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.audit import log_audit_event
from backend.config import Settings, get_settings
from backend.database import get_db
from backend.models import User, UserSession
from backend.security import constant_time_equals, hash_token


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: UserSession


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_auth_context(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """Validate opaque session cookie against server-side DB session store."""
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token or len(raw_token) < 20:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    token_digest = hash_token(raw_token)
    stmt = select(UserSession).where(UserSession.token_hash == token_digest)
    user_session = db.execute(stmt).scalar_one_or_none()
    now = datetime.now(timezone.utc)

    if (
        user_session is None
        or user_session.revoked_at is not None
        or _ensure_utc(user_session.expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or invalid. Please sign in again.",
        )

    user = db.get(User, user_session.user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or unavailable.",
        )

    # Touch last_seen_at without hammering DB on sub-minute polls
    if (now - _ensure_utc(user_session.last_seen_at)).total_seconds() >= 60:
        user_session.last_seen_at = now
        db.commit()

    return AuthContext(user=user, session=user_session)


def verify_csrf(
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """Enforce double-submit CSRF cookie + header bound to the server-side session."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return ctx

    cookie_csrf = request.cookies.get(settings.csrf_cookie_name, "")
    header_csrf = request.headers.get(settings.csrf_header_name, "")

    valid = (
        bool(cookie_csrf)
        and bool(header_csrf)
        and constant_time_equals(cookie_csrf, header_csrf)
        and constant_time_equals(hash_token(header_csrf), ctx.session.csrf_token_hash)
    )
    if not valid:
        log_audit_event(
            db,
            action="security.csrf_rejected",
            outcome="denied",
            actor_user_id=ctx.user.id,
            actor_username=ctx.user.username,
            target_type="endpoint",
            target_id=request.url.path,
            ip_address=getattr(request.state, "client_ip", "unknown"),
            request_id=getattr(request.state, "request_id", ""),
            metadata={"method": request.method},
            settings=settings,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )
    return ctx


def require_admin(
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """Require authenticated admin role; audit every unauthorized attempt."""
    if ctx.user.role != "admin":
        log_audit_event(
            db,
            action="security.admin_access_denied",
            outcome="denied",
            actor_user_id=ctx.user.id,
            actor_username=ctx.user.username,
            target_type="endpoint",
            target_id=request.url.path,
            ip_address=getattr(request.state, "client_ip", "unknown"),
            request_id=getattr(request.state, "request_id", ""),
            settings=settings,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return ctx


def require_admin_csrf(
    request: Request,
    ctx: AuthContext = Depends(verify_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthContext:
    """Require both admin role and valid CSRF token for admin mutations."""
    if ctx.user.role != "admin":
        log_audit_event(
            db,
            action="security.admin_access_denied",
            outcome="denied",
            actor_user_id=ctx.user.id,
            actor_username=ctx.user.username,
            target_type="endpoint",
            target_id=request.url.path,
            ip_address=getattr(request.state, "client_ip", "unknown"),
            request_id=getattr(request.state, "request_id", ""),
            settings=settings,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return ctx
