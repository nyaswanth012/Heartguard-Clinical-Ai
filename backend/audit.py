"""Tamper-evident HMAC-SHA256 hash-chained audit logging."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import Settings, get_settings
from backend.models import AuditLog
from backend.security import compute_hmac_sha256, constant_time_equals

GENESIS_HASH = "0" * 64


def _canonical_entry_payload(
    *,
    prev_hash: str,
    created_at_iso: str,
    actor_user_id: int | None,
    actor_username: str,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    ip_address: str,
    request_id: str,
    metadata_json: str,
) -> bytes:
    payload = {
        "prev_hash": prev_hash,
        "created_at": created_at_iso,
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "outcome": outcome,
        "ip_address": ip_address,
        "request_id": request_id,
        "metadata_json": metadata_json,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _normalize_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="microseconds")


def log_audit_event(
    db: Session,
    *,
    action: str,
    outcome: str = "success",
    actor_user_id: int | None = None,
    actor_username: str = "anonymous",
    target_type: str = "",
    target_id: str = "",
    ip_address: str = "unknown",
    request_id: str = "",
    metadata: dict[str, Any] | None = None,
    commit: bool = True,
    settings: Settings | None = None,
) -> AuditLog:
    """Append a signed, hash-chained audit record."""
    cfg = settings or get_settings()
    safe_meta = metadata or {}
    meta_json = json.dumps(safe_meta, sort_keys=True, separators=(",", ":"), default=str)[:4000]

    stmt = select(AuditLog.entry_hash).order_by(AuditLog.id.desc()).limit(1)
    prev_hash = db.execute(stmt).scalar_one_or_none() or GENESIS_HASH

    now = datetime.now(timezone.utc)
    created_iso = _normalize_iso(now)
    safe_actor = (actor_username or "anonymous")[:64]
    safe_action = action[:64]
    safe_target_type = target_type[:40]
    safe_target_id = str(target_id)[:64]
    safe_outcome = outcome[:16]
    safe_ip = ip_address[:64]
    safe_req_id = request_id[:64]

    canonical = _canonical_entry_payload(
        prev_hash=prev_hash,
        created_at_iso=created_iso,
        actor_user_id=actor_user_id,
        actor_username=safe_actor,
        action=safe_action,
        target_type=safe_target_type,
        target_id=safe_target_id,
        outcome=safe_outcome,
        ip_address=safe_ip,
        request_id=safe_req_id,
        metadata_json=meta_json,
    )
    entry_hash = compute_hmac_sha256(canonical, cfg.audit_signing_key)

    entry = AuditLog(
        actor_user_id=actor_user_id,
        actor_username=safe_actor,
        action=safe_action,
        target_type=safe_target_type,
        target_id=safe_target_id,
        outcome=safe_outcome,
        ip_address=safe_ip,
        request_id=safe_req_id,
        metadata_json=meta_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=now,
    )
    db.add(entry)
    if commit:
        db.commit()
        db.refresh(entry)
    else:
        db.flush()
    return entry


def verify_audit_chain(db: Session, settings: Settings | None = None) -> dict[str, Any]:
    """Verify the entire audit log HMAC chain from genesis to head."""
    cfg = settings or get_settings()
    rows = db.execute(select(AuditLog).order_by(AuditLog.id.asc())).scalars().all()
    expected_prev = GENESIS_HASH
    checked = 0

    for row in rows:
        checked += 1
        if not constant_time_equals(row.prev_hash, expected_prev):
            return {
                "valid": False,
                "checked_entries": checked,
                "broken_at_id": row.id,
                "reason": "Chain link mismatch (previous entry altered or deleted)",
            }
        canonical = _canonical_entry_payload(
            prev_hash=row.prev_hash,
            created_at_iso=_normalize_iso(row.created_at),
            actor_user_id=row.actor_user_id,
            actor_username=row.actor_username,
            action=row.action,
            target_type=row.target_type,
            target_id=row.target_id,
            outcome=row.outcome,
            ip_address=row.ip_address,
            request_id=row.request_id,
            metadata_json=row.metadata_json,
        )
        expected_hash = compute_hmac_sha256(canonical, cfg.audit_signing_key)
        if not constant_time_equals(row.entry_hash, expected_hash):
            return {
                "valid": False,
                "checked_entries": checked,
                "broken_at_id": row.id,
                "reason": "Entry HMAC signature mismatch (record content modified)",
            }
        expected_prev = row.entry_hash

    return {
        "valid": True,
        "checked_entries": checked,
        "broken_at_id": None,
        "head_hash": expected_prev if checked > 0 else GENESIS_HASH,
    }
