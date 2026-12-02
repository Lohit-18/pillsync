"""super_admin: PHI-blinded user lifecycle, quotas and platform telemetry."""
from __future__ import annotations

import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import AuditLogger, Principal, get_audit, get_db, require_roles
from app.core.redis_client import get_redis, tokens_used_today, user_daily_quota
from app.core.security import RefreshTokenStore, hash_password
from app.models.models import Role, User
from app.schemas.api import AdminCreateUser, AdminSetActive, AdminSetQuota, AdminUserOut

router = APIRouter(prefix="/admin", tags=["admin"])


def mask_email(email: str) -> str:
    local, _, domain = email.partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


@router.get("/users", response_model=list[AdminUserOut])
async def list_users(
    role: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_roles("super_admin")),
    session: AsyncSession = Depends(get_db),
) -> list[AdminUserOut]:
    q = select(User, Role.name).join(Role, Role.id == User.role_id).order_by(User.created_at.desc())
    if role:
        q = q.where(Role.name == role)
    rows = (await session.execute(q.limit(limit).offset(offset))).all()
    return [
        AdminUserOut(id=u.id, email_masked=mask_email(u.email), role=r, is_active=u.is_active,
                     totp_enabled=u.totp_enabled, locked_until=u.locked_until, created_at=u.created_at)
        for u, r in rows
    ]


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def provision_staff(
    body: AdminCreateUser,
    principal: Principal = Depends(require_roles("super_admin")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    if body.role == "patient":
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "patients self-register")
    role_id = (await session.execute(select(Role.id).where(Role.name == body.role))).scalar_one()
    temp_password = secrets.token_urlsafe(18)
    user = User(email=body.email.lower(), hashed_password=hash_password(temp_password), role_id=role_id)
    session.add(user)
    try:
        await session.flush()
    except IntegrityError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "email already registered") from exc
    await audit("USER_PROVISIONED", "user", user.id, {"role": body.role})
    # Shown exactly once; the user must enrol TOTP on first login.
    return {"user_id": str(user.id), "role": body.role, "temporary_password": temp_password}


@router.patch("/users/{user_id}/active")
async def set_active(
    user_id: uuid.UUID,
    body: AdminSetActive,
    principal: Principal = Depends(require_roles("super_admin")),
    session: AsyncSession = Depends(get_db),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    if user_id == principal.user_id:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "cannot change your own activation state")
    user = (await session.execute(select(User).where(User.id == user_id))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "user not found")
    user.is_active = body.is_active
    if body.is_active:
        user.failed_attempts = 0
        user.locked_until = None
    await session.flush()
    revoked = 0 if body.is_active else await RefreshTokenStore(get_redis()).revoke_all_for_user(user_id)
    await audit("USER_ACTIVATION_CHANGED", "user", user_id, {"is_active": body.is_active, "families_revoked": revoked},
                severity="warning" if not body.is_active else "info")
    return {"user_id": str(user_id), "is_active": body.is_active}


@router.put("/users/{user_id}/llm-quota")
async def set_quota(
    user_id: uuid.UUID,
    body: AdminSetQuota,
    principal: Principal = Depends(require_roles("super_admin")),
    audit: AuditLogger = Depends(get_audit),
) -> dict:
    await get_redis().set(f"llmquota:{user_id}", body.daily_tokens)
    await audit("LLM_QUOTA_CHANGED", "user", user_id, {"daily_tokens": body.daily_tokens})
    return {"user_id": str(user_id), "daily_tokens": body.daily_tokens}


@router.get("/users/{user_id}/llm-usage")
async def get_usage(user_id: uuid.UUID, principal: Principal = Depends(require_roles("super_admin"))) -> dict:
    redis = get_redis()
    return {"user_id": str(user_id), "used_today": await tokens_used_today(redis, str(user_id)),
            "daily_quota": await user_daily_quota(redis, str(user_id))}


@router.get("/metrics")
async def platform_metrics(
    principal: Principal = Depends(require_roles("super_admin")),
    session: AsyncSession = Depends(get_db),
) -> dict:
    """Aggregates only — computed by a SECURITY DEFINER function; no PHI row ever reaches the admin."""
    return (await session.execute(text("SELECT admin_platform_metrics()"))).scalar_one()
