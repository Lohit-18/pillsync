"""Prescriptions (clinician-signed), pharmacy verification with DDI gate, schedules and adherence."""
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from croniter import croniter
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AccessContext,
    AuditLogger,
    Principal,
    get_audit,
    get_db,
    get_principal,
    patient_access,
    require_roles,
    resolve_patient_access,
)
from app.core.security import hmac_hex
from app.models.models import AdherenceLog, DosageSchedule, Medication
from app.schemas.api import (
    AdherenceLogIn,
    AdherenceOut,
    DDIAlert,
    MedicationCreate,
    MedicationOut,
    PharmacyVerifyRequest,
)
from app.services.ddi_service import load_clinical_context, safety_precheck

router = APIRouter(tags=["clinical"])


def sign_prescription(clinician_id: uuid.UUID, patient_id: uuid.UUID, body: MedicationCreate, ts: str) -> str:
    """HMAC-SHA256 over the canonical prescription, bound to the TOTP-authenticated clinician."""
    canonical = json.dumps(
        {
            "clinician": str(clinician_id),
            "patient": str(patient_id),
            "drug_name": body.drug_name,
            "generic_name": body.generic_name.lower(),
            "rxnorm": body.rxnorm_code,
            "strength": body.dosage_strength,
            "form": body.form,
            "cron": body.schedule.cron_expression,
            "tz": body.schedule.timezone,
            "ts": ts,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hmac_hex("rx-signature", canonical)


def _validate_schedule(cron: str, tz: str) -> None:
    if not croniter.is_valid(cron):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "invalid cron expression")
    try:
        ZoneInfo(tz)
    except ZoneInfoNotFoundError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "unknown timezone") from exc
    # Reject schedules firing more than every 30 minutes (likely data-entry errors).
    it = croniter(cron, datetime.now(UTC))
    first, second = it.get_next(datetime), it.get_next(datetime)
    if (second - first) < timedelta(minutes=30):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "doses must be at least 30 minutes apart")


@router.get("/patients/{patient_id}/medications", response_model=list[MedicationOut])
async def list_medications(
    patient_id: uuid.UUID,
    ctx: AccessContext = Depends(patient_access("view_meds", allow_break_glass=True)),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> list[MedicationOut]:
    rows = (
        await session.execute(
            select(Medication).where(Medication.patient_id == patient_id).order_by(Medication.created_at.desc())
        )
    ).scalars().all()
    if ctx.basis != "self":
        await audit("PHI_VIEWED", "medications", patient_id, {"basis": ctx.basis, "count": len(rows)},
                    severity="high" if ctx.basis == "break_glass" else "info")
    return [MedicationOut.model_validate(m) for m in rows]


@router.post("/patients/{patient_id}/medications", status_code=status.HTTP_201_CREATED)
async def prescribe(
    patient_id: uuid.UUID,
    body: MedicationCreate,
    principal: Principal = Depends(require_roles("clinician")),
    ctx: AccessContext = Depends(patient_access("prescribe")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    _validate_schedule(body.schedule.cron_expression, body.schedule.timezone)
    clinical = await load_clinical_context(session, patient_id)
    alerts = await safety_precheck(session, clinical, candidate_generics={body.generic_name.lower()})
    ts = datetime.now(UTC).isoformat()
    med = Medication(
        patient_id=patient_id,
        prescribed_by_clinician_id=principal.user_id,
        drug_name=body.drug_name,
        generic_name=body.generic_name.lower(),
        rxnorm_code=body.rxnorm_code,
        dosage_strength=body.dosage_strength,
        form=body.form,
        verification_status="pending_pharmacy",
        digital_signature_hash=sign_prescription(principal.user_id, patient_id, body, ts),
    )
    session.add(med)
    await session.flush()
    sched = DosageSchedule(
        medication_id=med.id,
        patient_id=patient_id,
        cron_expression=body.schedule.cron_expression,
        timezone=body.schedule.timezone,
        with_food=body.schedule.with_food,
        special_instructions=body.schedule.special_instructions,
        start_date=body.schedule.start_date,
        end_date=body.schedule.end_date,
    )
    session.add(sched)
    await session.flush()
    await session.refresh(med)
    await audit("PRESCRIPTION_SIGNED", "medication", med.id,
                {"patient_id": str(patient_id), "generic": med.generic_name, "signed_at": ts,
                 "signature": med.digital_signature_hash, "ddi_alerts": len(alerts)})
    return {
        "medication": MedicationOut.model_validate(med).model_dump(mode="json"),
        "schedule_id": str(sched.id),
        "ddi_alerts": [a.model_dump() for a in alerts],
    }


@router.get("/pharmacy/queue", response_model=list[MedicationOut])
async def pharmacy_queue(
    principal: Principal = Depends(require_roles("pharmacist")),
    session: AsyncSession = Depends(get_db),
) -> list[MedicationOut]:
    """RLS limits rows to patients who granted this pharmacist ``verify_meds``."""
    rows = (
        await session.execute(
            select(Medication)
            .where(Medication.verification_status.in_(("pending_pharmacy", "flagged_interaction")))
            .order_by(Medication.created_at)
        )
    ).scalars().all()
    return [MedicationOut.model_validate(m) for m in rows]


@router.post("/medications/{medication_id}/pharmacy-review")
async def pharmacy_review(
    medication_id: uuid.UUID,
    body: PharmacyVerifyRequest,
    principal: Principal = Depends(require_roles("pharmacist")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    med = (await session.execute(select(Medication).where(Medication.id == medication_id))).scalar_one_or_none()
    if med is None:  # RLS hides medications without consent → indistinguishable from missing
        raise HTTPException(status.HTTP_404_NOT_FOUND, "medication not found")
    if await resolve_patient_access(session, principal, med.patient_id, "verify_meds", allow_break_glass=False) is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "no verify_meds consent")
    clinical = await load_clinical_context(session, med.patient_id)
    alerts: list[DDIAlert] = await safety_precheck(session, clinical, candidate_generics={med.generic_name})
    involving = [a for a in alerts if med.generic_name in (a.drug_a, a.drug_b)]
    blocking = [a for a in involving if a.severity in ("contraindicated", "allergy", "major")]

    if body.decision == "verify" and blocking and not body.override_interactions:
        new_status = "flagged_interaction"
    elif body.decision == "verify":
        if blocking and not (body.note and len(body.note) >= 20):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                "overriding a major/contraindicated interaction requires a note (>= 20 chars)")
        new_status = "verified"
    else:
        new_status = "flagged_interaction"
    med.verification_status = new_status
    med.verified_by_pharmacist_id = principal.user_id
    await session.flush()
    await audit("PHARMACY_REVIEW", "medication", med.id,
                {"decision": body.decision, "result": new_status, "override": body.override_interactions,
                 "blocking_alerts": len(blocking)},
                severity="high" if (blocking and new_status == "verified") else "info")
    return {"medication_id": str(med.id), "verification_status": new_status,
            "ddi_alerts": [a.model_dump() for a in involving]}


@router.get("/patients/{patient_id}/adherence", response_model=list[AdherenceOut])
async def list_adherence(
    patient_id: uuid.UUID,
    days: int = Query(default=14, ge=1, le=90),
    ctx: AccessContext = Depends(patient_access("view_adherence")),
    session: AsyncSession = Depends(get_db),
) -> list[AdherenceOut]:
    since = datetime.now(UTC) - timedelta(days=days)
    rows = (
        await session.execute(
            select(AdherenceLog)
            .where(AdherenceLog.patient_id == patient_id, AdherenceLog.scheduled_for >= since)
            .order_by(AdherenceLog.scheduled_for.desc())
        )
    ).scalars().all()
    return [AdherenceOut.model_validate(r) for r in rows]


@router.get("/patients/{patient_id}/schedules")
async def list_schedules(
    patient_id: uuid.UUID,
    ctx: AccessContext = Depends(patient_access("view_meds")),
    session: AsyncSession = Depends(get_db),
) -> list[dict]:
    rows = (
        await session.execute(
            select(DosageSchedule, Medication)
            .join(Medication, Medication.id == DosageSchedule.medication_id)
            .where(DosageSchedule.patient_id == patient_id, DosageSchedule.is_active.is_(True))
        )
    ).all()
    out = []
    for sched, med in rows:
        tz = ZoneInfo(sched.timezone)
        nxt = croniter(sched.cron_expression, datetime.now(tz)).get_next(datetime)
        out.append({
            "schedule_id": str(sched.id), "medication_id": str(med.id), "drug_name": med.drug_name,
            "dosage_strength": med.dosage_strength, "with_food": sched.with_food,
            "special_instructions": sched.special_instructions, "next_dose_at": nxt.astimezone(UTC).isoformat(),
            "verification_status": med.verification_status,
        })
    return out


@router.post("/adherence", response_model=AdherenceOut, status_code=status.HTTP_201_CREATED)
async def log_dose(
    body: AdherenceLogIn,
    principal: Principal = Depends(get_principal),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> AdherenceOut:
    sched = (
        await session.execute(select(DosageSchedule).where(DosageSchedule.id == uuid.UUID(body.schedule_id)))
    ).scalar_one_or_none()
    if sched is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "schedule not found")
    if await resolve_patient_access(session, principal, sched.patient_id, "log_adherence", allow_break_glass=False) is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "no log_adherence consent")
    scheduled_for = body.scheduled_for if body.scheduled_for.tzinfo else body.scheduled_for.replace(tzinfo=UTC)
    if abs((scheduled_for - datetime.now(UTC)).total_seconds()) > 36 * 3600:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "dose time outside the loggable window")
    existing = (
        await session.execute(
            select(AdherenceLog).where(AdherenceLog.schedule_id == sched.id, AdherenceLog.scheduled_for == scheduled_for)
        )
    ).scalar_one_or_none()
    now = datetime.now(UTC)
    if existing:
        existing.status = body.status
        existing.actioned_at = now
        existing.logged_by_user_id = principal.user_id
        log = existing
    else:
        log = AdherenceLog(schedule_id=sched.id, patient_id=sched.patient_id, scheduled_for=scheduled_for,
                           actioned_at=now, status=body.status, logged_by_user_id=principal.user_id)
        session.add(log)
    await session.flush()
    await audit("DOSE_LOGGED", "adherence_log", log.id,
                {"status": body.status, "on_behalf": principal.user_id != sched.patient_id})
    return AdherenceOut.model_validate(log)
