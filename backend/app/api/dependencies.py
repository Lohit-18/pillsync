"""Authentication, RBAC + ABAC (BOLA) guards, RLS context binding, break-glass guard, audit logger.

Every authorization decision made here is *re-enforced* by PostgreSQL RLS because
``get_db`` binds ``app.current_user_id`` / ``app.current_role`` on the same transaction.
"""
from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable, Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import ROLES_REQUIRING_TOTP
from app.core.database import app_sessionmaker, bind_rls_context
from app.core.redis_client import get_redis
from app.core.security import TokenError, decode_token, is_access_jti_denied
from app.models.models import BreakGlassSession, ConsentGrant, Role, User
from app.repositories.audit_repository import Severity, write_audit, write_audit_independent

ACCESS_COOKIE = "ps_at"
REFRESH_COOKIE = "ps_rt"
BREAK_GLASS_PURPOSES = frozenset({"view_meds", "view_profile", "emergency_read"})

AccessBasis = Literal["self", "consent", "break_glass"]


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    role: str
    email: str
    amr: tuple[str, ...]
    jti: str
    token_exp: datetime
    totp_enabled: bool


@dataclass(frozen=True)
class AccessContext:
    patient_id: uuid.UUID
    basis: AccessBasis
    purpose: str
    break_glass_session_id: uuid.UUID | None = None


def _unauthorized(detail: str = "authentication required") -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


def extract_access_token(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip() or None
    return request.cookies.get(ACCESS_COOKIE)


async def load_user_with_role(user_id: uuid.UUID) -> tuple[User, str] | None:
    async with app_sessionmaker()() as s:
        row = (
            await s.execute(select(User, Role.name).join(Role, Role.id == User.role_id).where(User.id == user_id))
        ).one_or_none()
        return (row[0], row[1]) if row else None


async def principal_from_token(token: str) -> Principal:
    try:
        claims = decode_token(token, "access")
    except TokenError as exc:
        raise _unauthorized("invalid or expired token") from exc
    if await is_access_jti_denied(get_redis(), claims["jti"]):
        raise _unauthorized("token revoked")
    loaded = await load_user_with_role(uuid.UUID(claims["sub"]))
    if loaded is None:
        raise _unauthorized("unknown subject")
    user, role_name = loaded
    if not user.is_active:
        raise _unauthorized("account disabled")
    if role_name != claims.get("role"):
        raise _unauthorized("role changed; re-authenticate")
    amr = tuple(claims.get("amr") or ())
    if role_name in ROLES_REQUIRING_TOTP and "totp" not in amr:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "multi-factor authentication required for this role")
    return Principal(
        user_id=user.id,
        role=role_name,
        email=user.email,
        amr=amr,
        jti=claims["jti"],
        token_exp=datetime.fromtimestamp(claims["exp"], UTC),
        totp_enabled=user.totp_enabled,
    )


async def get_principal(request: Request) -> Principal:
    token = extract_access_token(request)
    if not token:
        raise _unauthorized()
    principal = await principal_from_token(token)
    request.state.principal = principal
    return principal


def require_roles(*roles: str) -> Callable[..., Coroutine[Any, Any, Principal]]:
    allowed = frozenset(roles)

    async def _dep(principal: Principal = Depends(get_principal)) -> Principal:
        if principal.role not in allowed:
            await write_audit_independent(
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="RBAC_DENIED",
                resource_type="endpoint",
                payload={"required": sorted(allowed)},
                severity="warning",
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")
        return principal

    return _dep


async def get_db(principal: Principal = Depends(get_principal)) -> AsyncIterator[AsyncSession]:
    """One transaction per request with the RLS tenant context bound (SET LOCAL semantics)."""
    async with app_sessionmaker()() as session:
        async with session.begin():
            await bind_rls_context(session, principal.user_id, principal.role)
            yield session


async def get_anon_db() -> AsyncIterator[AsyncSession]:
    """Unauthenticated endpoints (login/register): RLS sees role 'anonymous' → zero PHI rows."""
    async with app_sessionmaker()() as session:
        async with session.begin():
            await bind_rls_context(session, None, "anonymous")
            yield session


async def resolve_patient_access(
    session: AsyncSession,
    principal: Principal,
    patient_id: uuid.UUID,
    purpose: str,
    *,
    allow_break_glass: bool,
) -> AccessContext | None:
    if principal.role == "patient":
        return AccessContext(patient_id, "self", purpose) if principal.user_id == patient_id else None
    if principal.role not in ("caregiver", "clinician", "pharmacist"):
        return None
    grant = (
        await session.execute(
            select(ConsentGrant.id).where(
                ConsentGrant.patient_id == patient_id,
                ConsentGrant.grantee_user_id == principal.user_id,
                ConsentGrant.grantee_role == principal.role,
                ConsentGrant.status == "active",
                ConsentGrant.purpose_scope.contains([purpose]),
            )
        )
    ).first()
    if grant:
        return AccessContext(patient_id, "consent", purpose)
    if allow_break_glass and principal.role == "clinician" and purpose in BREAK_GLASS_PURPOSES:
        bg = (
            await session.execute(
                select(BreakGlassSession.id)
                .where(
                    BreakGlassSession.clinician_id == principal.user_id,
                    BreakGlassSession.patient_id == patient_id,
                    BreakGlassSession.expires_at > datetime.now(UTC),
                )
                .order_by(BreakGlassSession.expires_at.desc())
            )
        ).first()
        if bg:
            return AccessContext(patient_id, "break_glass", purpose, bg[0])
    return None


def patient_access(purpose: str, *, allow_break_glass: bool = False) -> Callable[..., Coroutine[Any, Any, AccessContext]]:
    """ABAC/BOLA guard for routes with a ``{patient_id}`` path parameter."""

    async def _dep(
        patient_id: uuid.UUID,
        principal: Principal = Depends(get_principal),
        session: AsyncSession = Depends(get_db),
    ) -> AccessContext:
        ctx = await resolve_patient_access(session, principal, patient_id, purpose, allow_break_glass=allow_break_glass)
        if ctx is None:
            await write_audit_independent(
                actor_id=principal.user_id,
                actor_role=principal.role,
                action="BOLA_DENIED",
                resource_type="patient",
                resource_id=patient_id,
                payload={"purpose": purpose},
                severity="warning",
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "no active consent for this patient and purpose")
        return ctx

    return _dep


async def require_active_break_glass(
    session: AsyncSession, principal: Principal, patient_id: uuid.UUID
) -> BreakGlassSession:
    if principal.role != "clinician":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "break-glass is clinician-only")
    row = (
        await session.execute(
            select(BreakGlassSession)
            .where(
                BreakGlassSession.clinician_id == principal.user_id,
                BreakGlassSession.patient_id == patient_id,
                BreakGlassSession.expires_at > datetime.now(UTC),
            )
            .order_by(BreakGlassSession.expires_at.desc())
        )
    ).scalars().first()
    if row is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "no active break-glass session")
    return row


class AuditLogger:
    """Writes into the caller's transaction: the audit row commits atomically with the change."""

    def __init__(self, session: AsyncSession, principal: Principal) -> None:
        self.session = session
        self.principal = principal

    async def __call__(
        self,
        action: str,
        resource_type: str,
        resource_id: str | uuid.UUID | None = None,
        payload: dict[str, Any] | None = None,
        severity: Severity = "info",
    ) -> tuple[int, str]:
        return await write_audit(
            self.session,
            actor_id=self.principal.user_id,
            actor_role=self.principal.role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            payload=payload,
            severity=severity,
        )


async def get_audit(
    session: AsyncSession = Depends(get_db), principal: Principal = Depends(get_principal)
) -> AuditLogger:
    return AuditLogger(session, principal)
