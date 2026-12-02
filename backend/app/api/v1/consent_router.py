"""Unified DPDP consent manager: OTP invites, redemption, revocation, listings."""
from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import AuditLogger, Principal, get_audit, get_db, require_roles
from app.core.database import maint_sessionmaker
from app.core.redis_client import RateLimitExceeded, get_redis, sliding_window_hit
from app.core.security import constant_time_equals, hmac_hex
from app.models.models import ConsentGrant
from app.repositories.audit_repository import write_audit, write_audit_independent
from app.schemas.api import (
    ALLOWED_PURPOSES,
    ConsentInviteRequest,
    ConsentInviteResponse,
    ConsentOut,
    ConsentRedeemRequest,
)
from app.services.notification_service import get_notifier

router = APIRouter(prefix="/consent", tags=["consent"])

OTP_TTL = timedelta(minutes=10)
MAX_OTP_ATTEMPTS = 5


def _otp_hash(grant_id: uuid.UUID, otp: str) -> str:
    return hmac_hex("consent-otp", str(grant_id), otp)


@router.post("/invites", response_model=ConsentInviteResponse, status_code=status.HTTP_201_CREATED)
async def create_invite(
    body: ConsentInviteRequest,
    principal: Principal = Depends(require_roles("patient")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> ConsentInviteResponse:
    disallowed = set(body.purpose_scope) - ALLOWED_PURPOSES[body.grantee_role]
    if disallowed:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, f"purposes not permitted for {body.grantee_role}: {sorted(disallowed)}"
        )
    grant_id = uuid.uuid4()
    otp = f"{secrets.randbelow(1_000_000):06d}"
    expires = datetime.now(UTC) + OTP_TTL
    session.add(
        ConsentGrant(
            id=grant_id,
            patient_id=principal.user_id,
            grantee_role=body.grantee_role,
            purpose_scope=sorted(set(body.purpose_scope)),
            status="pending",
            invite_otp_hash=_otp_hash(grant_id, otp),
            otp_expires_at=expires,
        )
    )
    await session.flush()
    await audit("CONSENT_INVITE_CREATED", "consent_grant", grant_id,
                {"grantee_role": body.grantee_role, "purpose_scope": sorted(set(body.purpose_scope))})
    return ConsentInviteResponse(grant_id=grant_id, otp=otp, expires_at=expires)


@router.post("/redeem", response_model=ConsentOut)
async def redeem_invite(
    body: ConsentRedeemRequest,
    principal: Principal = Depends(require_roles("caregiver", "clinician", "pharmacist")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> ConsentOut:
    try:
        await sliding_window_hit(get_redis(), f"consent-redeem:{principal.user_id}", 10, 600)
    except RateLimitExceeded as exc:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many attempts",
                            headers={"Retry-After": str(exc.retry_after)}) from exc
    grant_id = uuid.UUID(body.grant_id)
    # No row lock here: a failed attempt is recorded by an independent transaction, which
    # would deadlock against a lock held by this one. Activation below is a guarded UPDATE.
    grant = (await session.execute(select(ConsentGrant).where(ConsentGrant.id == grant_id))).scalar_one_or_none()
    generic = HTTPException(status.HTTP_400_BAD_REQUEST, "invite invalid, expired or already used")
    if grant is None or grant.status != "pending" or grant.invite_otp_hash is None:
        raise generic
    if grant.grantee_role != principal.role:
        raise generic
    if grant.otp_expires_at is None or grant.otp_expires_at < datetime.now(UTC):
        raise generic  # stale invites are marked expired lazily by GET /consent
    if not constant_time_equals(grant.invite_otp_hash, _otp_hash(grant.id, body.otp)):
        attempts = grant.otp_failed_attempts + 1
        # Persist the attempt counter in an independent transaction: the request
        # transaction is rolled back by the raise below.
        async with maint_sessionmaker()() as s:
            async with s.begin():
                await s.execute(
                    update(ConsentGrant).where(ConsentGrant.id == grant.id).values(
                        otp_failed_attempts=attempts,
                        status="expired" if attempts >= MAX_OTP_ATTEMPTS else "pending",
                        invite_otp_hash=None if attempts >= MAX_OTP_ATTEMPTS else grant.invite_otp_hash,
                    )
                )
                await write_audit(s, actor_id=principal.user_id, actor_role=principal.role,
                                  action="CONSENT_OTP_FAILED", resource_type="consent_grant",
                                  resource_id=grant.id, payload={"attempts": attempts}, severity="warning")
        raise generic
    activated = (
        await session.execute(
            update(ConsentGrant)
            .where(
                ConsentGrant.id == grant.id,
                ConsentGrant.status == "pending",
                ConsentGrant.invite_otp_hash == grant.invite_otp_hash,
            )
            .values(grantee_user_id=principal.user_id, status="active",
                    granted_at=datetime.now(UTC), invite_otp_hash=None)
            .returning(ConsentGrant.id)
        )
    ).first()
    if activated is None:  # lost a race with a concurrent redemption
        raise generic
    await session.refresh(grant)
    await audit("CONSENT_GRANTED", "consent_grant", grant.id,
                {"patient_id": str(grant.patient_id), "purpose_scope": grant.purpose_scope})
    await get_notifier().notify_users(
        [grant.patient_id], kind="consent_granted", title="Access granted",
        body=f"A {principal.role} now has access to your records ({', '.join(grant.purpose_scope)}).",
        data={"grant_id": str(grant.id)},
    )
    return ConsentOut.model_validate(grant)


@router.post("/{grant_id}/revoke", response_model=ConsentOut)
async def revoke_grant(
    grant_id: uuid.UUID,
    principal: Principal = Depends(require_roles("patient", "caregiver", "clinician", "pharmacist")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> ConsentOut:
    """Patients revoke any of their grants; grantees may relinquish their own."""
    grant = (
        await session.execute(select(ConsentGrant).where(ConsentGrant.id == grant_id).with_for_update())
    ).scalar_one_or_none()
    owns = grant is not None and (
        (principal.role == "patient" and grant.patient_id == principal.user_id)
        or grant.grantee_user_id == principal.user_id
    )
    if grant is None or not owns:
        await write_audit_independent(actor_id=principal.user_id, actor_role=principal.role, action="BOLA_DENIED",
                                      resource_type="consent_grant", resource_id=grant_id, severity="warning")
        raise HTTPException(status.HTTP_404_NOT_FOUND, "grant not found")
    if grant.status in ("revoked", "expired"):
        return ConsentOut.model_validate(grant)
    grant.status = "revoked"
    grant.revoked_at = datetime.now(UTC)
    grant.invite_otp_hash = None
    await session.flush()
    await audit("CONSENT_REVOKED", "consent_grant", grant.id, {"patient_id": str(grant.patient_id)})
    notify = [u for u in (grant.patient_id, grant.grantee_user_id) if u and u != principal.user_id]
    if notify:
        await get_notifier().notify_users(notify, kind="consent_revoked", title="Access revoked",
                                          body="A data-sharing consent was revoked.", data={"grant_id": str(grant.id)})
    return ConsentOut.model_validate(grant)


@router.get("", response_model=list[ConsentOut])
async def list_grants(
    principal: Principal = Depends(require_roles("patient", "caregiver", "clinician", "pharmacist")),
    session: AsyncSession = Depends(get_db),
) -> list[ConsentOut]:
    q = select(ConsentGrant).order_by(ConsentGrant.created_at.desc())
    if principal.role == "patient":
        q = q.where(ConsentGrant.patient_id == principal.user_id)
    else:
        q = q.where(ConsentGrant.grantee_user_id == principal.user_id)
    now = datetime.now(UTC)
    grants = (await session.execute(q)).scalars().all()
    for g in grants:  # lazily expire stale invites
        if g.status == "pending" and g.otp_expires_at and g.otp_expires_at < now:
            g.status = "expired"
            g.invite_otp_hash = None
    await session.flush()
    return [ConsentOut.model_validate(g) for g in grants]


@router.get("/patients", response_model=list[ConsentOut])
async def my_patients(
    principal: Principal = Depends(require_roles("caregiver", "clinician", "pharmacist")),
    session: AsyncSession = Depends(get_db),
) -> list[ConsentOut]:
    rows = (
        await session.execute(
            select(ConsentGrant).where(
                ConsentGrant.grantee_user_id == principal.user_id,
                ConsentGrant.status == "active",
            )
        )
    ).scalars().all()
    return [ConsentOut.model_validate(g) for g in rows]
