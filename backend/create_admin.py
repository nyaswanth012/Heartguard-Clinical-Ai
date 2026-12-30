"""CLI helper to securely create or promote an administrator account.

Usage:
    python -m backend.create_admin --username admin --email admin@example.com
"""

from __future__ import annotations

import argparse
import getpass
import sys

from sqlalchemy import or_, select

from backend.audit import log_audit_event
from backend.config import get_settings
from backend.database import create_all_tables, get_session_factory, init_db_engine
from backend.models import User
from backend.security import hash_password, validate_password_strength


def main() -> int:
    parser = argparse.ArgumentParser(description="Create or promote a HeartGuard admin account.")
    parser.add_argument("--username", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--full-name", default="System Administrator")
    parser.add_argument("--password", default="")
    args = parser.parse_args()

    username = args.username.strip().lower()
    email = args.email.strip().lower()
    password = args.password or getpass.getpass("Enter strong admin password: ")

    errors = validate_password_strength(password, username=username, email=email)
    if errors:
        print("Password does not meet policy:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    settings = get_settings()
    init_db_engine(settings.database_url)
    create_all_tables()

    db = get_session_factory()()
    try:
        existing = db.execute(
            select(User).where(or_(User.username == username, User.email == email))
        ).scalar_one_or_none()
        if existing:
            existing.role = "admin"
            existing.is_active = True
            existing.failed_login_attempts = 0
            existing.locked_until = None
            existing.password_hash = hash_password(password)
            log_audit_event(
                db,
                action="admin.cli_promoted",
                outcome="success",
                actor_username="cli",
                target_type="user",
                target_id=str(existing.id),
                settings=settings,
            )
            print(f"[OK] Promoted & updated admin account '{existing.username}'.")
        else:
            user = User(
                username=username,
                email=email,
                full_name=args.full_name.strip(),
                password_hash=hash_password(password),
                role="admin",
                is_active=True,
            )
            db.add(user)
            db.flush()
            log_audit_event(
                db,
                action="admin.cli_created",
                outcome="success",
                actor_username="cli",
                target_type="user",
                target_id=str(user.id),
                commit=False,
                settings=settings,
            )
            db.commit()
            print(f"[OK] Created admin account '{user.username}'.")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
