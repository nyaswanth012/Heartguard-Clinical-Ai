"""Role-protected Administrator Console & tamper-evident Audit Log Viewer router."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.orm import Session

from backend.audit import log_audit_event, verify_audit_chain
from backend.config import Settings, get_settings
from backend.database import check_db_health, get_db, get_engine
from backend.deps import AuthContext, require_admin, require_admin_csrf
from backend.ml.engine import get_ml_engine
from backend.models import Assessment, AuditLog, User, UserSession
from backend.schemas import AdminUserUpdate

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


@router.get("/overview")
def admin_overview(
    _ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    now = datetime.now(timezone.utc)
    total_users = db.execute(select(func.count(User.id))).scalar_one()
    active_users = db.execute(select(func.count(User.id)).where(User.is_active.is_(True))).scalar_one()
    admin_count = db.execute(select(func.count(User.id)).where(User.role == "admin")).scalar_one()
    locked_users = db.execute(
        select(func.count(User.id)).where(User.locked_until.is_not(None), User.locked_until > now)
    ).scalar_one()
    total_assessments = db.execute(select(func.count(Assessment.id))).scalar_one()
    active_sessions = db.execute(
        select(func.count(UserSession.id)).where(
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
        )
    ).scalar_one()
    total_audit_logs = db.execute(select(func.count(AuditLog.id))).scalar_one()
    failed_logins = db.execute(
        select(func.count(AuditLog.id)).where(
            AuditLog.action.in_(("auth.login", "auth.account_locked", "auth.login_rate_limited")),
            AuditLog.outcome.in_(("failure", "denied")),
        )
    ).scalar_one()

    dist_rows = db.execute(
        select(Assessment.risk_level, func.count(Assessment.id)).group_by(Assessment.risk_level)
    ).all()
    risk_distribution = {"LOW_RISK": 0, "MODERATE_RISK": 0, "HIGH_RISK": 0}
    for level, cnt in dist_rows:
        if level in risk_distribution:
            risk_distribution[level] = int(cnt)

    engine = get_ml_engine()
    return {
        "users": {
            "total": int(total_users),
            "active": int(active_users),
            "admins": int(admin_count),
            "locked": int(locked_users),
        },
        "assessments": {
            "total": int(total_assessments),
            "distribution": risk_distribution,
        },
        "security": {
            "active_sessions": int(active_sessions),
            "total_audit_logs": int(total_audit_logs),
            "failed_or_blocked_logins": int(failed_logins),
        },
        "system": {
            "database_healthy": check_db_health(),
            "database_dialect": get_engine().dialect.name,
            "model_version": engine.model_version,
            "model_signature_verified": engine.signature_verified,
        },
    }


@router.get("/users")
def list_users(
    search: str | None = Query(default=None, max_length=80),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    filters = []
    if search:
        term = f"%{search.strip().lower()}%"
        filters.append(
            or_(
                func.lower(User.username).like(term),
                func.lower(User.email).like(term),
                func.lower(User.full_name).like(term),
            )
        )

    total = db.execute(select(func.count(User.id)).where(*filters)).scalar_one()
    users = db.execute(
        select(User).where(*filters).order_by(User.id.asc()).offset(offset).limit(limit)
    ).scalars().all()

    assessment_counts = dict(
        db.execute(select(Assessment.user_id, func.count(Assessment.id)).group_by(Assessment.user_id)).all()
    )

    now = datetime.now(timezone.utc)
    items = []
    for u in users:
        locked = bool(
            u.locked_until is not None
            and (u.locked_until if u.locked_until.tzinfo else u.locked_until.replace(tzinfo=timezone.utc)) > now
        )
        items.append(
            {
                "id": u.id,
                "username": u.username,
                "email": u.email,
                "full_name": u.full_name,
                "role": u.role,
                "is_active": u.is_active,
                "is_locked": locked,
                "failed_login_attempts": u.failed_login_attempts,
                "assessment_count": int(assessment_counts.get(u.id, 0)),
                "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
                "created_at": u.created_at.isoformat(),
            }
        )
    return {"total": int(total), "items": items}


@router.patch("/users/{user_id}")
def update_user(
    user_id: int,
    payload: AdminUserUpdate,
    request: Request,
    ctx: AuthContext = Depends(require_admin_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")

    changes: dict = {}

    if payload.role is not None and payload.role != target.role:
        if target.role == "admin" and payload.role != "admin":
            active_admins = db.execute(
                select(func.count(User.id)).where(User.role == "admin", User.is_active.is_(True))
            ).scalar_one()
            if active_admins <= 1:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Cannot demote the last active administrator.",
                )
        changes["role"] = {"from": target.role, "to": payload.role}
        target.role = payload.role

    if payload.is_active is not None and payload.is_active != target.is_active:
        if target.id == ctx.user.id and not payload.is_active:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="You cannot deactivate your own admin account.",
            )
        if not payload.is_active and target.role == "admin":
            active_admins = db.execute(
                select(func.count(User.id)).where(User.role == "admin", User.is_active.is_(True))
            ).scalar_one()
            if active_admins <= 1:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Cannot deactivate the last active administrator.",
                )
        changes["is_active"] = {"from": target.is_active, "to": payload.is_active}
        target.is_active = payload.is_active

        if not payload.is_active:
            now = datetime.now(timezone.utc)
            sessions = db.execute(
                select(UserSession).where(
                    UserSession.user_id == target.id,
                    UserSession.revoked_at.is_(None),
                )
            ).scalars().all()
            for s in sessions:
                s.revoked_at = now
            changes["revoked_sessions"] = len(sessions)

    if payload.unlock:
        target.failed_login_attempts = 0
        target.locked_until = None
        changes["unlocked"] = True

    if not changes:
        return {"message": "No changes applied.", "user_id": target.id}

    log_audit_event(
        db,
        action="admin.user_updated",
        outcome="success",
        actor_user_id=ctx.user.id,
        actor_username=ctx.user.username,
        target_type="user",
        target_id=str(target.id),
        ip_address=getattr(request.state, "client_ip", "unknown"),
        request_id=getattr(request.state, "request_id", ""),
        metadata=changes,
        commit=False,
        settings=settings,
    )
    db.commit()
    return {"message": "User updated successfully.", "user_id": target.id, "changes": changes}


@router.get("/audit-logs")
def get_audit_logs(
    action: str | None = Query(default=None, max_length=64),
    outcome: str | None = Query(default=None, pattern="^(success|failure|denied)$"),
    actor: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict:
    filters = []
    if action:
        filters.append(AuditLog.action.like(f"%{action.strip()}%"))
    if outcome:
        filters.append(AuditLog.outcome == outcome)
    if actor:
        filters.append(func.lower(AuditLog.actor_username).like(f"%{actor.strip().lower()}%"))

    total = db.execute(select(func.count(AuditLog.id)).where(*filters)).scalar_one()
    rows = db.execute(
        select(AuditLog)
        .where(*filters)
        .order_by(desc(AuditLog.id))
        .offset(offset)
        .limit(limit)
    ).scalars().all()

    items = []
    for row in rows:
        try:
            meta = json.loads(row.metadata_json or "{}")
        except json.JSONDecodeError:
            meta = {}
        items.append(
            {
                "id": row.id,
                "actor_user_id": row.actor_user_id,
                "actor_username": row.actor_username,
                "action": row.action,
                "target_type": row.target_type,
                "target_id": row.target_id,
                "outcome": row.outcome,
                "ip_address": row.ip_address,
                "request_id": row.request_id,
                "metadata": meta,
                "prev_hash_short": row.prev_hash[:12],
                "entry_hash_short": row.entry_hash[:12],
                "created_at": row.created_at.isoformat(),
            }
        )
    return {"total": int(total), "limit": limit, "offset": offset, "items": items}


@router.get("/audit-logs/verify")
def verify_audit_log_integrity(
    _ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    return verify_audit_chain(db, settings)


@router.get("/system")
def get_system_status(
    _ctx: AuthContext = Depends(require_admin),
    settings: Settings = Depends(get_settings),
) -> dict:
    engine = get_ml_engine()
    return {
        "app_name": settings.app_name,
        "app_version": settings.app_version,
        "environment": settings.environment,
        "database_healthy": check_db_health(),
        "database_dialect": get_engine().dialect.name,
        "security_controls": {
            "cookie_secure": settings.effective_cookie_secure,
            "csrf_protection": "double-submit + session-bound SHA-256",
            "password_hash": "bcrypt (cost 12) + SHA-256 pre-hash",
            "clinical_encryption": "Fernet (AES-128-CBC + HMAC-SHA256) with per-user HKDF",
            "audit_integrity": "HMAC-SHA256 hash chain",
            "model_serialization": "pickle-free JSON + HMAC-SHA256 signature",
            "require_model_signature": settings.require_model_signature,
            "allow_registration": settings.allow_registration,
        },
        "ml_engine": engine.metadata(),
    }
