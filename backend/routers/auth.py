"""Hardened authentication & session management router."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from backend.audit import log_audit_event
from backend.config import Settings, get_settings
from backend.database import get_db
from backend.deps import AuthContext, get_auth_context, verify_csrf
from backend.models import User, UserSession
from backend.rate_limit import rate_limiter
from backend.schemas import (
    ChangePasswordRequest,
    LoginRequest,
    RegisterRequest,
    SessionPublic,
    UserPublic,
)
from backend.security import (
    generate_token,
    hash_password,
    hash_token,
    validate_password_strength,
    verify_password,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

# Pre-computed dummy hash for constant-time check when user does not exist
_DUMMY_HASH = hash_password("HeartGuard-Timing-Defense-Placeholder!99", rounds=10)


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _user_to_public(user: User) -> UserPublic:
    role = "admin" if user.role == "admin" else "user"
    return UserPublic(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=role,
        is_active=user.is_active,
        last_login_at=user.last_login_at,
        created_at=user.created_at,
    )


def _set_auth_cookies(
    response: Response,
    *,
    session_token: str,
    csrf_token: str,
    settings: Settings,
) -> None:
    max_age = settings.session_ttl_seconds
    secure = settings.effective_cookie_secure
    response.set_cookie(
        key=settings.session_cookie_name,
        value=session_token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )
    # Readable by same-origin JS to echo in X-CSRF-Token header (double-submit bound to DB session)
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        max_age=max_age,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
    )


def _clear_auth_cookies(response: Response, settings: Settings) -> None:
    secure = settings.effective_cookie_secure
    response.delete_cookie(key=settings.session_cookie_name, path="/", httponly=True, secure=secure, samesite="lax")
    response.delete_cookie(key=settings.csrf_cookie_name, path="/", httponly=False, secure=secure, samesite="lax")


def _issue_session(
    db: Session,
    *,
    user: User,
    request: Request,
    settings: Settings,
) -> tuple[UserSession, str, str]:
    raw_session = generate_token(32)
    raw_csrf = generate_token(32)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=settings.session_ttl_seconds)

    user_session = UserSession(
        user_id=user.id,
        token_hash=hash_token(raw_session),
        csrf_token_hash=hash_token(raw_csrf),
        ip_address=getattr(request.state, "client_ip", "unknown")[:64],
        user_agent=request.headers.get("user-agent", "")[:255],
        created_at=now,
        last_seen_at=now,
        expires_at=expires,
    )
    db.add(user_session)
    db.flush()
    return user_session, raw_session, raw_csrf


@router.post("/register", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UserPublic:
    client_ip = getattr(request.state, "client_ip", "unknown")
    req_id = getattr(request.state, "request_id", "")

    if not settings.allow_registration:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Self-registration is currently disabled.",
        )

    rl = rate_limiter.check(
        f"register:{client_ip}",
        limit=settings.register_rate_limit_max,
        window_seconds=settings.register_rate_limit_window_seconds,
    )
    if not rl.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts. Please try again later.",
            headers={"Retry-After": str(rl.retry_after_seconds)},
        )

    pw_errors = validate_password_strength(
        payload.password, username=payload.username, email=payload.email
    )
    if pw_errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(pw_errors))

    existing = db.execute(
        select(User).where(or_(User.username == payload.username, User.email == payload.email))
    ).scalar_one_or_none()
    if existing is not None:
        log_audit_event(
            db,
            action="auth.register",
            outcome="failure",
            actor_username=payload.username,
            target_type="user",
            ip_address=client_ip,
            request_id=req_id,
            metadata={"reason": "duplicate_account"},
            settings=settings,
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with that username or email already exists.",
        )

    # Always assign least-privilege 'user' role on public registration
    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role="user",
        is_active=True,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.flush()

    _, raw_session, raw_csrf = _issue_session(db, user=user, request=request, settings=settings)
    log_audit_event(
        db,
        action="auth.register",
        outcome="success",
        actor_user_id=user.id,
        actor_username=user.username,
        target_type="user",
        target_id=str(user.id),
        ip_address=client_ip,
        request_id=req_id,
        commit=False,
        settings=settings,
    )
    db.commit()
    db.refresh(user)

    _set_auth_cookies(response, session_token=raw_session, csrf_token=raw_csrf, settings=settings)
    return _user_to_public(user)


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    client_ip = getattr(request.state, "client_ip", "unknown")
    req_id = getattr(request.state, "request_id", "")
    identifier = payload.identifier.strip().lower()

    # Dual sliding-window rate limits: per IP and per account identifier
    ip_rl = rate_limiter.check(
        f"login:ip:{client_ip}",
        limit=settings.login_rate_limit_max,
        window_seconds=settings.login_rate_limit_window_seconds,
    )
    id_rl = rate_limiter.check(
        f"login:id:{identifier}",
        limit=settings.login_rate_limit_max,
        window_seconds=settings.login_rate_limit_window_seconds,
    )
    if not ip_rl.allowed or not id_rl.allowed:
        retry_after = max(ip_rl.retry_after_seconds, id_rl.retry_after_seconds)
        log_audit_event(
            db,
            action="auth.login_rate_limited",
            outcome="denied",
            actor_username=identifier[:64],
            ip_address=client_ip,
            request_id=req_id,
            settings=settings,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please wait before trying again.",
            headers={"Retry-After": str(retry_after)},
        )

    user = db.execute(
        select(User).where(or_(User.username == identifier, User.email == identifier))
    ).scalar_one_or_none()

    now = datetime.now(timezone.utc)

    # Constant-time dummy check if user is missing
    if user is None:
        verify_password(payload.password, _DUMMY_HASH)
        log_audit_event(
            db,
            action="auth.login",
            outcome="failure",
            actor_username=identifier[:64],
            ip_address=client_ip,
            request_id=req_id,
            metadata={"reason": "invalid_credentials"},
            settings=settings,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
        )

    locked_until = _utc(user.locked_until)
    if locked_until and locked_until > now:
        remaining = int((locked_until - now).total_seconds()) + 1
        log_audit_event(
            db,
            action="auth.login_blocked_locked",
            outcome="denied",
            actor_user_id=user.id,
            actor_username=user.username,
            target_type="user",
            target_id=str(user.id),
            ip_address=client_ip,
            request_id=req_id,
            settings=settings,
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account is temporarily locked due to repeated failed attempts.",
            headers={"Retry-After": str(max(1, remaining))},
        )

    if not user.is_active:
        verify_password(payload.password, _DUMMY_HASH)
        log_audit_event(
            db,
            action="auth.login_blocked_inactive",
            outcome="denied",
            actor_user_id=user.id,
            actor_username=user.username,
            target_type="user",
            target_id=str(user.id),
            ip_address=client_ip,
            request_id=req_id,
            settings=settings,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
        )

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.account_lockout_threshold:
            user.locked_until = now + timedelta(seconds=settings.account_lockout_seconds)
            event_action = "auth.account_locked"
        else:
            event_action = "auth.login"
        log_audit_event(
            db,
            action=event_action,
            outcome="failure",
            actor_user_id=user.id,
            actor_username=user.username,
            target_type="user",
            target_id=str(user.id),
            ip_address=client_ip,
            request_id=req_id,
            metadata={"failed_attempts": user.failed_login_attempts},
            commit=False,
            settings=settings,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
        )

    # Successful login: reset lockout counters & revoke previous token from cookie (fixation guard)
    prev_cookie = request.cookies.get(settings.session_cookie_name)
    if prev_cookie:
        prev_sess = db.execute(
            select(UserSession).where(UserSession.token_hash == hash_token(prev_cookie))
        ).scalar_one_or_none()
        if prev_sess and prev_sess.revoked_at is None:
            prev_sess.revoked_at = now

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now

    rate_limiter.reset(f"login:id:{identifier}")

    _, raw_session, raw_csrf = _issue_session(db, user=user, request=request, settings=settings)
    log_audit_event(
        db,
        action="auth.login",
        outcome="success",
        actor_user_id=user.id,
        actor_username=user.username,
        target_type="user",
        target_id=str(user.id),
        ip_address=client_ip,
        request_id=req_id,
        commit=False,
        settings=settings,
    )
    db.commit()

    _set_auth_cookies(response, session_token=raw_session, csrf_token=raw_csrf, settings=settings)
    return {"user": _user_to_public(user).model_dump(mode="json"), "csrf_token": raw_csrf}


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(verify_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    ctx.session.revoked_at = datetime.now(timezone.utc)
    log_audit_event(
        db,
        action="auth.logout",
        outcome="success",
        actor_user_id=ctx.user.id,
        actor_username=ctx.user.username,
        target_type="session",
        target_id=str(ctx.session.id),
        ip_address=getattr(request.state, "client_ip", "unknown"),
        request_id=getattr(request.state, "request_id", ""),
        commit=False,
        settings=settings,
    )
    db.commit()
    _clear_auth_cookies(response, settings)
    return {"message": "Signed out successfully."}


@router.get("/me", response_model=UserPublic)
def get_me(ctx: AuthContext = Depends(get_auth_context)) -> UserPublic:
    return _user_to_public(ctx.user)


@router.get("/sessions", response_model=list[SessionPublic])
def list_sessions(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> list[SessionPublic]:
    now = datetime.now(timezone.utc)
    rows = db.execute(
        select(UserSession)
        .where(
            UserSession.user_id == ctx.user.id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
        .order_by(UserSession.last_seen_at.desc())
    ).scalars().all()
    return [
        SessionPublic(
            id=row.id,
            ip_address=row.ip_address,
            user_agent=row.user_agent,
            created_at=row.created_at,
            last_seen_at=row.last_seen_at,
            expires_at=row.expires_at,
            is_current=(row.id == ctx.session.id),
        )
        for row in rows
    ]


@router.delete("/sessions/{session_id}")
def revoke_session(
    session_id: int,
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(verify_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    target = db.execute(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == ctx.user.id,
            UserSession.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")

    target.revoked_at = datetime.now(timezone.utc)
    log_audit_event(
        db,
        action="auth.session_revoked",
        outcome="success",
        actor_user_id=ctx.user.id,
        actor_username=ctx.user.username,
        target_type="session",
        target_id=str(session_id),
        ip_address=getattr(request.state, "client_ip", "unknown"),
        request_id=getattr(request.state, "request_id", ""),
        commit=False,
        settings=settings,
    )
    db.commit()

    if session_id == ctx.session.id:
        _clear_auth_cookies(response, settings)
    return {"message": "Session revoked."}


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    ctx: AuthContext = Depends(verify_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    client_ip = getattr(request.state, "client_ip", "unknown")
    req_id = getattr(request.state, "request_id", "")

    if not verify_password(payload.current_password, ctx.user.password_hash):
        log_audit_event(
            db,
            action="auth.password_change",
            outcome="failure",
            actor_user_id=ctx.user.id,
            actor_username=ctx.user.username,
            target_type="user",
            target_id=str(ctx.user.id),
            ip_address=client_ip,
            request_id=req_id,
            metadata={"reason": "wrong_current_password"},
            settings=settings,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )

    if payload.new_password == payload.current_password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from your current password.",
        )

    errors = validate_password_strength(
        payload.new_password, username=ctx.user.username, email=ctx.user.email
    )
    if errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=" ".join(errors))

    now = datetime.now(timezone.utc)
    ctx.user.password_hash = hash_password(payload.new_password)
    ctx.user.password_changed_at = now

    # Revoke ALL existing sessions (including current), then issue a fresh rotated session
    active_sessions = db.execute(
        select(UserSession).where(
            UserSession.user_id == ctx.user.id,
            UserSession.revoked_at.is_(None),
        )
    ).scalars().all()
    for s in active_sessions:
        s.revoked_at = now

    _, raw_session, raw_csrf = _issue_session(db, user=ctx.user, request=request, settings=settings)
    log_audit_event(
        db,
        action="auth.password_change",
        outcome="success",
        actor_user_id=ctx.user.id,
        actor_username=ctx.user.username,
        target_type="user",
        target_id=str(ctx.user.id),
        ip_address=client_ip,
        request_id=req_id,
        metadata={"revoked_sessions": len(active_sessions)},
        commit=False,
        settings=settings,
    )
    db.commit()

    _set_auth_cookies(response, session_token=raw_session, csrf_token=raw_csrf, settings=settings)
    return {"message": "Password updated. All other sessions were signed out.", "csrf_token": raw_csrf}
