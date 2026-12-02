"""Break-glass emergency access + compliance-auditor ledger verification and review."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AuditLogger,
    Principal,
    get_audit,
    get_db,
    require_active_break_glass,
    require_roles,
)
from app.models.models import BreakGlassSession, ConsentGrant, Medication, PatientProfile, Role, User
from app.schemas.api import (
    AuditChainResult,
    BreakGlassRequest,
    BreakGlassReview,
    EmergencySnapshot,
    MedicationOut,
)
from app.services.ddi_service import ACTIVE_STATUSES
from app.services.notification_service import Notifier, get_notifier

router = APIRouter(tags=["emergency", "compliance"])
BREAK_GLASS_TTL = timedelta(minutes=30)


async def _snapshot(session: AsyncSession, bg: BreakGlassSession) -> EmergencySnapshot:
    profile = (
        await session.execute(select(PatientProfile).where(PatientProfile.user_id == bg.patient_id))
    ).scalar_one_or_none()
    meds = (
        await session.execute(
            select(Medication).where(
                Medication.patient_id == bg.patient_id, Medication.verification_status.in_(ACTIVE_STATUSES)
            )
        )
    ).scalars().all()
    return EmergencySnapshot(
        session_id=bg.id,
        patient_id=bg.patient_id,
        expires_at=bg.expires_at,
        blood_group=profile.blood_group if profile else None,
        allergies=list(profile.allergies) if profile else [],
        chronic_conditions=list(profile.chronic_conditions) if profile else [],
        active_medications=[MedicationOut.model_validate(m) for m in meds],
    )


@router.post("/emergency/break-glass", response_model=EmergencySnapshot, status_code=status.HTTP_201_CREATED)
async def break_glass(
    body: BreakGlassRequest,
    principal: Principal = Depends(require_roles("clinician")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
    notifier: Notifier = Depends(get_notifier),
) -> EmergencySnapshot:
    patient_id = uuid.UUID(body.patient_id)
    patient = (
        await session.execute(
            select(User).join(Role, Role.id == User.role_id).where(
                User.id == patient_id, Role.name == "patient", User.is_active.is_(True)
            )
        )
    ).scalar_one_or_none()
    if patient is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "patient not found")
    recent = (
        await session.execute(
            text("SELECT count(*) FROM break_glass_sessions WHERE clinician_id = :c AND granted_at > now() - interval '24 hours'"),
            {"c": principal.user_id},
        )
    ).scalar_one()
    if recent >= 5:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "break-glass limit reached; contact compliance")

    now = datetime.now(UTC)
    bg = BreakGlassSession(
        clinician_id=principal.user_id,
        patient_id=patient_id,
        justification=body.clinical_justification,
        granted_at=now,
        expires_at=now + BREAK_GLASS_TTL,
    )
    session.add(bg)
    await session.flush()  # RLS now admits this clinician for emergency_read purposes
    snapshot = await _snapshot(session, bg)

    caregivers = (
        await session.execute(
            select(ConsentGrant.grantee_user_id).where(
                ConsentGrant.patient_id == patient_id,
                ConsentGrant.grantee_role == "caregiver",
                ConsentGrant.status == "active",
            )
        )
    ).scalars().all()
    auditors = (
        await session.execute(
            select(User.id, User.email).join(Role, Role.id == User.role_id).where(
                Role.name == "compliance_auditor", User.is_active.is_(True)
            )
        )
    ).all()

    seq, _ = await audit(
        "BREAK_GLASS_GRANTED",
        "patient",
        patient_id,
        {
            "break_glass_session_id": str(bg.id),
            "expires_at": bg.expires_at.isoformat(),
            "justification_length": len(body.clinical_justification),
            "notified_caregivers": len(caregivers),
            "notified_auditors": len(auditors),
        },
        severity="high",
    )
    recipients = [patient_id, *[c for c in caregivers if c], *[a.id for a in auditors]]
    await notifier.notify_users(
        recipients,
        kind="break_glass",
        title="Emergency access to medical records",
        body="A clinician invoked emergency (break-glass) access to a patient record for 30 minutes.",
        severity="high",
        data={"break_glass_session_id": str(bg.id), "patient_id": str(patient_id), "audit_seq_id": seq},
        emails=[patient.email, *[a.email for a in auditors]],
    )
    return snapshot


@router.get("/emergency/break-glass/{patient_id}", response_model=EmergencySnapshot)
async def break_glass_snapshot(
    patient_id: uuid.UUID,
    principal: Principal = Depends(require_roles("clinician")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> EmergencySnapshot:
    bg = await require_active_break_glass(session, principal, patient_id)
    snap = await _snapshot(session, bg)
    await audit("BREAK_GLASS_READ", "patient", patient_id, {"break_glass_session_id": str(bg.id)}, severity="high")
    return snap


# ── Compliance auditor ───────────────────────────────────────────────────────
@router.get("/audit/verify", response_model=AuditChainResult)
async def verify_chain(
    from_seq: int | None = Query(default=None, ge=1),
    to_seq: int | None = Query(default=None, ge=1),
    principal: Principal = Depends(require_roles("compliance_auditor")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> AuditChainResult:
    row = (
        await session.execute(text("SELECT * FROM verify_audit_chain(:f, :t)"), {"f": from_seq, "t": to_seq})
    ).one()
    result = AuditChainResult(
        is_valid=row.is_valid,
        rows_checked=row.rows_checked,
        first_broken_seq=row.first_broken_seq,
        reason=row.reason,
        head_seq=row.head_seq,
        head_hash=row.head_hash,
        verified_at=datetime.now(UTC),
    )
    await audit("AUDIT_CHAIN_VERIFIED", "audit_logs", None,
                {"is_valid": result.is_valid, "rows_checked": result.rows_checked,
                 "first_broken_seq": result.first_broken_seq, "head_hash": result.head_hash},
                severity="info" if result.is_valid else "critical")
    return result


@router.get("/audit/logs")
async def list_audit_logs(
    action: str | None = Query(default=None, max_length=64),
    severity: str | None = Query(default=None, pattern="^(info|warning|high|critical)$"),
    before_seq: int | None = Query(default=None, ge=1),
    limit: int = Query(default=100, ge=1, le=500),
    principal: Principal = Depends(require_roles("compliance_auditor")),
    session: AsyncSession = Depends(get_db),
) -> list[dict]:
    clauses, params = [], {"limit": limit}
    if action:
        clauses.append("action = :action")
        params["action"] = action
    if severity:
        clauses.append("severity = :severity")
        params["severity"] = severity
    if before_seq:
        clauses.append("seq_id < :before")
        params["before"] = before_seq
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = await session.execute(
        text(
            "SELECT seq_id, actor_id, actor_role, action, severity, resource_type, resource_id, "
            "host(ip_address) AS ip, request_id, payload_summary, prev_hash, row_hash, created_at "
            f"FROM audit_logs {where} ORDER BY seq_id DESC LIMIT :limit"
        ),
        params,
    )
    return [dict(r._mapping) | {"created_at": r.created_at.isoformat()} for r in rows]


@router.get("/audit/break-glass")
async def list_break_glass(
    unreviewed_only: bool = True,
    principal: Principal = Depends(require_roles("compliance_auditor")),
    session: AsyncSession = Depends(get_db),
) -> list[dict]:
    q = select(BreakGlassSession).order_by(BreakGlassSession.granted_at.desc()).limit(200)
    if unreviewed_only:
        q = q.where(BreakGlassSession.reviewed_by_auditor_id.is_(None))
    rows = (await session.execute(q)).scalars().all()
    return [
        {"id": str(r.id), "clinician_id": str(r.clinician_id), "patient_id": str(r.patient_id),
         "justification": r.justification, "granted_at": r.granted_at.isoformat(),
         "expires_at": r.expires_at.isoformat(),
         "reviewed_by_auditor_id": str(r.reviewed_by_auditor_id) if r.reviewed_by_auditor_id else None,
         "review_notes": r.review_notes}
        for r in rows
    ]


@router.post("/audit/break-glass/{session_id}/review")
async def review_break_glass(
    session_id: uuid.UUID,
    body: BreakGlassReview,
    principal: Principal = Depends(require_roles("compliance_auditor")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    bg = (await session.execute(select(BreakGlassSession).where(BreakGlassSession.id == session_id))).scalar_one_or_none()
    if bg is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "session not found")
    if bg.reviewed_by_auditor_id is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "already reviewed")
    bg.reviewed_by_auditor_id = principal.user_id
    bg.review_notes = body.review_notes
    await session.flush()
    await audit("BREAK_GLASS_REVIEWED", "break_glass_session", bg.id, {"clinician_id": str(bg.clinician_id)})
    return {"id": str(bg.id), "reviewed": True}
