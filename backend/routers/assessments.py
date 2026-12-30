"""Authenticated, encrypted, per-user cardiac assessments router."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from backend.audit import log_audit_event
from backend.config import Settings, get_settings
from backend.database import get_db
from backend.deps import AuthContext, get_auth_context, verify_csrf
from backend.ml.engine import get_ml_engine
from backend.models import Assessment
from backend.rate_limit import rate_limiter
from backend.recommendations import (
    MEDICAL_DISCLAIMER,
    generate_assistant_reply,
    get_diet_plan,
    get_precautions,
)
from backend.schemas import (
    AssessmentDetail,
    AssessmentSummary,
    AssistantRequest,
    ClinicalInput,
)
from backend.security import (
    compute_record_mac,
    decrypt_clinical_payload,
    encrypt_clinical_payload,
    sanitize_csv_cell,
    verify_record_mac,
)

router = APIRouter(prefix="/api/v1/assessments", tags=["assessments"])


def _safe_decrypt_and_verify(
    record: Assessment, settings: Settings
) -> tuple[dict[str, Any], bool]:
    mac_ok = verify_record_mac(
        user_id=record.user_id,
        encrypted_payload=record.encrypted_clinical_data,
        risk_percentage=record.risk_percentage,
        risk_level=record.risk_level,
        model_version=record.model_version,
        mac_hex=record.record_mac,
        settings=settings,
    )
    if not mac_ok:
        return {}, False
    try:
        data = decrypt_clinical_payload(
            record.encrypted_clinical_data, record.user_id, settings
        )
        return data, True
    except ValueError:
        return {}, False


def _to_summary(record: Assessment, settings: Settings) -> AssessmentSummary:
    clinical, integrity_ok = _safe_decrypt_and_verify(record, settings)
    return AssessmentSummary(
        id=record.id,
        age=clinical.get("age") if integrity_ok else None,
        sex=clinical.get("sex") if integrity_ok else None,
        resting_blood_pressure=clinical.get("resting_blood_pressure") if integrity_ok else None,
        cholesterol=clinical.get("cholesterol") if integrity_ok else None,
        max_heart_rate=clinical.get("max_heart_rate") if integrity_ok else None,
        risk_percentage=record.risk_percentage,
        risk_level=record.risk_level,
        disease_votes=record.disease_votes,
        total_models=record.total_models,
        model_version=record.model_version,
        integrity_verified=integrity_ok,
        created_at=record.created_at,
    )


def _to_detail(record: Assessment, settings: Settings) -> AssessmentDetail:
    clinical, integrity_ok = _safe_decrypt_and_verify(record, settings)
    try:
        breakdown = json.loads(record.model_breakdown_json or "{}")
    except json.JSONDecodeError:
        breakdown = {}

    diagnosis = (
        "Low Estimated Heart Disease Risk"
        if record.risk_level == "LOW_RISK"
        else "Moderate Estimated Heart Disease Risk"
        if record.risk_level == "MODERATE_RISK"
        else "Elevated Estimated Heart Disease Risk"
    )
    return AssessmentDetail(
        id=record.id,
        age=clinical.get("age") if integrity_ok else None,
        sex=clinical.get("sex") if integrity_ok else None,
        resting_blood_pressure=clinical.get("resting_blood_pressure") if integrity_ok else None,
        cholesterol=clinical.get("cholesterol") if integrity_ok else None,
        max_heart_rate=clinical.get("max_heart_rate") if integrity_ok else None,
        risk_percentage=record.risk_percentage,
        risk_level=record.risk_level,
        disease_votes=record.disease_votes,
        total_models=record.total_models,
        model_version=record.model_version,
        integrity_verified=integrity_ok,
        created_at=record.created_at,
        clinical_data=clinical if integrity_ok else {},
        model_breakdown=breakdown,
        precautions=get_precautions(record.risk_level),
        diet_plan=get_diet_plan(record.risk_level),
        diagnosis=diagnosis,
        disclaimer=MEDICAL_DISCLAIMER,
    )


@router.get("/model-info")
def get_model_info(_ctx: AuthContext = Depends(get_auth_context)) -> dict:
    engine = get_ml_engine()
    return engine.metadata()


@router.post("", response_model=AssessmentDetail, status_code=status.HTTP_201_CREATED)
def create_assessment(
    payload: ClinicalInput,
    request: Request,
    ctx: AuthContext = Depends(verify_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AssessmentDetail:
    client_ip = getattr(request.state, "client_ip", "unknown")
    req_id = getattr(request.state, "request_id", "")

    rl = rate_limiter.check(
        f"predict:user:{ctx.user.id}",
        limit=settings.predict_rate_limit_max,
        window_seconds=settings.predict_rate_limit_window_seconds,
    )
    if not rl.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Assessment rate limit reached. Please wait a moment.",
            headers={"Retry-After": str(rl.retry_after_seconds)},
        )

    engine = get_ml_engine()
    prediction = engine.predict(payload.to_feature_vector())

    clinical_dict = payload.model_dump()
    encrypted = encrypt_clinical_payload(clinical_dict, ctx.user.id, settings)
    mac = compute_record_mac(
        user_id=ctx.user.id,
        encrypted_payload=encrypted,
        risk_percentage=prediction["risk_percentage"],
        risk_level=prediction["risk_level"],
        model_version=prediction["model_version"],
        settings=settings,
    )

    record = Assessment(
        user_id=ctx.user.id,
        encrypted_clinical_data=encrypted,
        record_mac=mac,
        risk_percentage=prediction["risk_percentage"],
        risk_level=prediction["risk_level"],
        disease_votes=prediction["disease_votes"],
        total_models=prediction["total_models"],
        model_version=prediction["model_version"],
        model_breakdown_json=json.dumps(prediction["model_breakdown"], sort_keys=True),
        created_at=datetime.now(timezone.utc),
    )
    db.add(record)
    db.flush()

    # Audit stores metadata only — never raw patient clinical values
    log_audit_event(
        db,
        action="assessment.created",
        outcome="success",
        actor_user_id=ctx.user.id,
        actor_username=ctx.user.username,
        target_type="assessment",
        target_id=str(record.id),
        ip_address=client_ip,
        request_id=req_id,
        metadata={
            "risk_level": record.risk_level,
            "model_version": record.model_version,
        },
        commit=False,
        settings=settings,
    )
    db.commit()
    db.refresh(record)
    return _to_detail(record, settings)


@router.get("")
def list_assessments(
    risk_level: str | None = Query(default=None, pattern="^(LOW_RISK|MODERATE_RISK|HIGH_RISK)$"),
    date_from: str | None = Query(default=None, max_length=32),
    date_to: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    filters = [Assessment.user_id == ctx.user.id]
    if risk_level:
        filters.append(Assessment.risk_level == risk_level)
    if date_from:
        try:
            dt_from = datetime.fromisoformat(date_from).replace(tzinfo=timezone.utc)
            filters.append(Assessment.created_at >= dt_from)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid date_from format.") from exc
    if date_to:
        try:
            dt_to = datetime.fromisoformat(date_to).replace(
                hour=23, minute=59, second=59, tzinfo=timezone.utc
            )
            filters.append(Assessment.created_at <= dt_to)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid date_to format.") from exc

    total = db.execute(select(func.count(Assessment.id)).where(*filters)).scalar_one()
    rows = db.execute(
        select(Assessment)
        .where(*filters)
        .order_by(desc(Assessment.created_at), desc(Assessment.id))
        .offset(offset)
        .limit(limit)
    ).scalars().all()

    return {
        "total": int(total),
        "limit": limit,
        "offset": offset,
        "items": [_to_summary(row, settings).model_dump(mode="json") for row in rows],
    }


@router.get("/stats")
def get_my_stats(
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
) -> dict:
    rows = db.execute(
        select(Assessment)
        .where(Assessment.user_id == ctx.user.id)
        .order_by(desc(Assessment.created_at), desc(Assessment.id))
    ).scalars().all()

    total = len(rows)
    counts = {"LOW_RISK": 0, "MODERATE_RISK": 0, "HIGH_RISK": 0}
    for r in rows:
        if r.risk_level in counts:
            counts[r.risk_level] += 1

    avg_risk = round(sum(r.risk_percentage for r in rows) / total, 1) if total else 0.0
    latest = None
    if rows:
        top = rows[0]
        latest = {
            "id": top.id,
            "risk_percentage": top.risk_percentage,
            "risk_level": top.risk_level,
            "disease_votes": top.disease_votes,
            "total_models": top.total_models,
            "created_at": top.created_at.isoformat(),
        }

    trend = [
        {
            "id": r.id,
            "risk_percentage": r.risk_percentage,
            "risk_level": r.risk_level,
            "created_at": r.created_at.isoformat(),
        }
        for r in reversed(rows[:14])
    ]

    engine = get_ml_engine()
    return {
        "total_assessments": total,
        "average_risk": avg_risk,
        "distribution": counts,
        "latest": latest,
        "trend": trend,
        "model_summary": {
            "model_version": engine.model_version,
            "signature_verified": engine.signature_verified,
            "dataset_rows": engine.dataset_info.get("rows", 0),
            "cv_folds": engine.dataset_info.get("cv_folds", 0),
            "ensemble_metrics": engine.metrics.get("ensemble", {}),
            "warning": engine.dataset_info.get("warning", ""),
        },
    }


@router.get("/export")
def export_my_assessments_csv(
    request: Request,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    rows = db.execute(
        select(Assessment)
        .where(Assessment.user_id == ctx.user.id)
        .order_by(desc(Assessment.created_at), desc(Assessment.id))
        .limit(500)
    ).scalars().all()

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "created_at",
            "risk_percentage",
            "risk_level",
            "disease_votes",
            "total_models",
            "age",
            "sex",
            "resting_blood_pressure",
            "cholesterol",
            "max_heart_rate",
            "st_depression",
            "model_version",
            "integrity_verified",
        ]
    )
    for r in rows:
        clinical, ok = _safe_decrypt_and_verify(r, settings)
        raw_row = [
            r.id,
            r.created_at.isoformat(),
            r.risk_percentage,
            r.risk_level,
            r.disease_votes,
            r.total_models,
            clinical.get("age", "") if ok else "",
            clinical.get("sex", "") if ok else "",
            clinical.get("resting_blood_pressure", "") if ok else "",
            clinical.get("cholesterol", "") if ok else "",
            clinical.get("max_heart_rate", "") if ok else "",
            clinical.get("st_depression", "") if ok else "",
            r.model_version,
            "verified" if ok else "TAMPERED",
        ]
        writer.writerow([sanitize_csv_cell(v) for v in raw_row])

    log_audit_event(
        db,
        action="assessment.exported_csv",
        outcome="success",
        actor_user_id=ctx.user.id,
        actor_username=ctx.user.username,
        target_type="assessment",
        ip_address=getattr(request.state, "client_ip", "unknown"),
        request_id=getattr(request.state, "request_id", ""),
        metadata={"row_count": len(rows)},
        settings=settings,
    )

    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="heartguard_assessments.csv"',
            "Cache-Control": "no-store",
        },
    )


@router.get("/{assessment_id}", response_model=AssessmentDetail)
def get_assessment(
    assessment_id: int,
    ctx: AuthContext = Depends(get_auth_context),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AssessmentDetail:
    # Return 404 (not 403) when owned by another user to prevent ID enumeration (IDOR guard)
    record = db.execute(
        select(Assessment).where(
            Assessment.id == assessment_id,
            Assessment.user_id == ctx.user.id,
        )
    ).scalar_one_or_none()
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")
    return _to_detail(record, settings)


@router.delete("/{assessment_id}")
def delete_assessment(
    assessment_id: int,
    request: Request,
    ctx: AuthContext = Depends(verify_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    record = db.execute(
        select(Assessment).where(
            Assessment.id == assessment_id,
            Assessment.user_id == ctx.user.id,
        )
    ).scalar_one_or_none()
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Assessment not found.")

    db.delete(record)
    log_audit_event(
        db,
        action="assessment.deleted",
        outcome="success",
        actor_user_id=ctx.user.id,
        actor_username=ctx.user.username,
        target_type="assessment",
        target_id=str(assessment_id),
        ip_address=getattr(request.state, "client_ip", "unknown"),
        request_id=getattr(request.state, "request_id", ""),
        commit=False,
        settings=settings,
    )
    db.commit()
    return {"message": "Assessment deleted."}


@router.post("/assistant")
def ask_assistant(
    payload: AssistantRequest,
    ctx: AuthContext = Depends(verify_csrf),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    latest = db.execute(
        select(Assessment)
        .where(Assessment.user_id == ctx.user.id)
        .order_by(desc(Assessment.created_at), desc(Assessment.id))
        .limit(1)
    ).scalar_one_or_none()

    latest_summary = None
    if latest is not None:
        clinical, ok = _safe_decrypt_and_verify(latest, settings)
        latest_summary = {
            "risk_percentage": latest.risk_percentage,
            "risk_level": latest.risk_level,
            "disease_votes": latest.disease_votes,
            "total_models": latest.total_models,
            "resting_blood_pressure": clinical.get("resting_blood_pressure") if ok else "N/A",
            "cholesterol": clinical.get("cholesterol") if ok else "N/A",
            "max_heart_rate": clinical.get("max_heart_rate") if ok else "N/A",
        }

    return {
        "reply": generate_assistant_reply(payload.message, latest_summary),
        "disclaimer": MEDICAL_DISCLAIMER,
    }
