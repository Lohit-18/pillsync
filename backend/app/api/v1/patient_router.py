"""Patient profile (envelope-encrypted), DPDP data export and crypto-shredding erasure."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    AccessContext,
    AuditLogger,
    Principal,
    get_audit,
    get_db,
    patient_access,
    require_roles,
)
from app.api.v1.auth_router import clear_session_cookies
from app.core.crypto_service import (
    PROFILE_ENCRYPTED_FIELDS,
    CryptoShreddedError,
    get_crypto,
    load_patient_dek,
    shred_patient_data,
)
from app.core.redis_client import get_redis
from app.core.security import RefreshTokenStore, deny_access_jti, verify_password
from app.models.models import AdherenceLog, ConsentGrant, DosageSchedule, Medication, PatientProfile, User
from app.schemas.api import ErasureRequest, ProfileOut, ProfileUpdate

router = APIRouter(prefix="/patients", tags=["patients"])


async def _decrypt_profile(session: AsyncSession, patient_id: uuid.UUID) -> ProfileOut:
    profile = (
        await session.execute(select(PatientProfile).where(PatientProfile.user_id == patient_id))
    ).scalar_one_or_none()
    if profile is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "profile not found")
    try:
        dek = await load_patient_dek(session, patient_id)
    except CryptoShreddedError as exc:
        raise HTTPException(status.HTTP_410_GONE, "patient data has been erased") from exc
    crypto = get_crypto()
    dec = {f: crypto.decrypt_field(dek, patient_id, f, getattr(profile, f"{f}_enc")) for f in PROFILE_ENCRYPTED_FIELDS}
    return ProfileOut(
        user_id=patient_id,
        blood_group=profile.blood_group,
        allergies=list(profile.allergies),
        chronic_conditions=list(profile.chronic_conditions),
        preferred_language=profile.preferred_language,
        **dec,
    )


@router.get("/me/profile", response_model=ProfileOut)
async def get_my_profile(
    principal: Principal = Depends(require_roles("patient")),
    session: AsyncSession = Depends(get_db),
) -> ProfileOut:
    return await _decrypt_profile(session, principal.user_id)


@router.put("/me/profile", response_model=ProfileOut)
async def update_my_profile(
    body: ProfileUpdate,
    principal: Principal = Depends(require_roles("patient")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> ProfileOut:
    pid = principal.user_id
    profile = (await session.execute(select(PatientProfile).where(PatientProfile.user_id == pid))).scalar_one()
    try:
        dek = await load_patient_dek(session, pid)
    except CryptoShreddedError as exc:
        raise HTTPException(status.HTTP_410_GONE, "patient data has been erased") from exc
    crypto = get_crypto()
    changes = body.model_dump(exclude_unset=True)
    for field in PROFILE_ENCRYPTED_FIELDS:
        if field in changes:
            value = changes[field]
            if field == "dob" and value is not None:
                value = value.isoformat()
            setattr(profile, f"{field}_enc", crypto.encrypt_field(dek, pid, field, value))
    for field in ("blood_group", "preferred_language"):
        if field in changes:
            setattr(profile, field, changes[field])
    for field in ("allergies", "chronic_conditions"):
        if field in changes and changes[field] is not None:
            setattr(profile, field, sorted({s.strip().lower() for s in changes[field] if s.strip()}))
    profile.updated_at = datetime.now(UTC)
    await session.flush()
    await audit("PROFILE_UPDATED", "patient_profile", pid, {"fields": sorted(changes)})
    return await _decrypt_profile(session, pid)


@router.get("/{patient_id}/profile", response_model=ProfileOut)
async def get_patient_profile(
    patient_id: uuid.UUID,
    ctx: AccessContext = Depends(patient_access("view_profile")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> ProfileOut:
    out = await _decrypt_profile(session, patient_id)
    await audit("PHI_VIEWED", "patient_profile", patient_id, {"basis": ctx.basis})
    return out


@router.get("/me/export")
async def export_my_data(
    principal: Principal = Depends(require_roles("patient")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    """DPDP Act s.11 right to access: everything we hold about the Data Principal, decrypted."""
    pid = principal.user_id
    profile = await _decrypt_profile(session, pid)
    meds = (await session.execute(select(Medication).where(Medication.patient_id == pid))).scalars().all()
    schedules = (await session.execute(select(DosageSchedule).where(DosageSchedule.patient_id == pid))).scalars().all()
    logs = (await session.execute(select(AdherenceLog).where(AdherenceLog.patient_id == pid))).scalars().all()
    consents = (await session.execute(select(ConsentGrant).where(ConsentGrant.patient_id == pid))).scalars().all()
    await audit("DATA_EXPORTED", "patient", pid, {"medications": len(meds), "adherence_logs": len(logs)})
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "account": {"user_id": str(pid), "email": principal.email},
        "profile": profile.model_dump(mode="json"),
        "medications": [
            {"id": str(m.id), "drug_name": m.drug_name, "generic_name": m.generic_name,
             "dosage_strength": m.dosage_strength, "form": m.form, "status": m.verification_status,
             "created_at": m.created_at.isoformat()} for m in meds
        ],
        "schedules": [
            {"id": str(s.id), "medication_id": str(s.medication_id), "cron": s.cron_expression,
             "timezone": s.timezone, "with_food": s.with_food, "start_date": s.start_date.isoformat(),
             "end_date": s.end_date.isoformat() if s.end_date else None, "is_active": s.is_active} for s in schedules
        ],
        "adherence_logs": [
            {"scheduled_for": a.scheduled_for.isoformat(), "status": a.status,
             "actioned_at": a.actioned_at.isoformat() if a.actioned_at else None} for a in logs
        ],
        "consents": [
            {"id": str(c.id), "grantee_role": c.grantee_role, "purpose_scope": c.purpose_scope, "status": c.status,
             "granted_at": c.granted_at.isoformat() if c.granted_at else None,
             "revoked_at": c.revoked_at.isoformat() if c.revoked_at else None} for c in consents
        ],
    }


@router.post("/me/erasure")
async def erase_my_data(
    body: ErasureRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(require_roles("patient")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    """DPDP right to erasure via crypto-shredding. Irreversible."""
    user = (await session.execute(select(User).where(User.id == principal.user_id))).scalar_one()
    if not verify_password(body.password, user.hashed_password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "password confirmation failed")
    try:
        cert = await shred_patient_data(session, principal.user_id)
    except CryptoShreddedError as exc:
        raise HTTPException(status.HTTP_410_GONE, "already erased") from exc
    seq, row_hash = await audit(
        "DPDP_ERASURE_CERTIFICATE", "patient", principal.user_id, cert.as_payload(), severity="high"
    )
    redis = get_redis()
    await RefreshTokenStore(redis).revoke_all_for_user(principal.user_id)
    await deny_access_jti(redis, principal.jti, principal.token_exp)
    clear_session_cookies(response)
    return {**cert.as_payload(), "audit_seq_id": seq, "audit_row_hash": row_hash}
