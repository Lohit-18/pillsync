"""Authentication: registration, password + TOTP login, refresh rotation, logout."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies import (
    ACCESS_COOKIE,
    REFRESH_COOKIE,
    Principal,
    get_anon_db,
    get_principal,
    load_user_with_role,
)
from app.core.config import ROLES_REQUIRING_TOTP, get_settings
from app.core.crypto_service import create_patient_dek, get_crypto
from app.core.database import bind_rls_context, maint_sessionmaker
from app.core.redis_client import RateLimitExceeded, get_redis, sliding_window_hit
from app.core.security import (
    RefreshTokenError,
    RefreshTokenReuseDetected,
    RefreshTokenStore,
    TokenError,
    consume_backup_code,
    create_access_token,
    create_mfa_pending_token,
    decode_token,
    deny_access_jti,
    generate_backup_codes,
    generate_totp_secret,
    hash_password,
    password_needs_rehash,
    totp_provisioning_uri,
    verify_password,
    verify_totp,
)
from app.middleware.request_context import current_request_meta
from app.models.models import PatientProfile, Role, User
from app.repositories.audit_repository import write_audit, write_audit_independent
from app.schemas.api import (
    LoginRequest,
    LoginResponse,
    MeResponse,
    RegisterPatientRequest,
    TotpEnrollResponse,
    TotpVerifyRequest,
)

router = APIRouter(prefix="/auth", tags=["auth"])

MFA_COOKIE = "ps_mfa"
AUTH_COOKIE_PATH = "/api/v1/auth"
MAX_FAILED_ATTEMPTS = 5
MAX_LOCK_MINUTES = 24 * 60


# ── cookie helpers ───────────────────────────────────────────────────────────
def _cookie_kwargs() -> dict:
    return {"httponly": True, "secure": get_settings().cookie_secure, "samesite": "strict"}


def set_session_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    s = get_settings()
    response.set_cookie(ACCESS_COOKIE, access_token, max_age=s.access_token_ttl_seconds, path="/api", **_cookie_kwargs())
    response.set_cookie(
        REFRESH_COOKIE, refresh_token, max_age=s.refresh_token_ttl_seconds, path=AUTH_COOKIE_PATH, **_cookie_kwargs()
    )
    response.delete_cookie(MFA_COOKIE, path=AUTH_COOKIE_PATH, **_cookie_kwargs())


def clear_session_cookies(response: Response) -> None:
    response.delete_cookie(ACCESS_COOKIE, path="/api", **_cookie_kwargs())
    response.delete_cookie(REFRESH_COOKIE, path=AUTH_COOKIE_PATH, **_cookie_kwargs())
    response.delete_cookie(MFA_COOKIE, path=AUTH_COOKIE_PATH, **_cookie_kwargs())


async def _issue_session(response: Response, user_id: uuid.UUID, role: str, amr: list[str]) -> datetime:
    access = create_access_token(user_id, role, amr)
    refresh = await RefreshTokenStore(get_redis()).issue(user_id, role, amr)
    set_session_cookies(response, access.token, refresh)
    response.headers["X-Access-Token-Expires"] = access.expires_at.isoformat()
    return access.expires_at


async def _rate_limit(key: str, limit: int, window: int) -> None:
    try:
        await sliding_window_hit(get_redis(), key, limit, window)
    except RateLimitExceeded as exc:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "too many attempts", headers={"Retry-After": str(exc.retry_after)}
        ) from exc


# ── registration (patients self-register; staff are provisioned by super_admin) ─
@router.post("/register", response_model=LoginResponse, status_code=status.HTTP_201_CREATED)
async def register_patient(
    body: RegisterPatientRequest, response: Response, session: AsyncSession = Depends(get_anon_db)
) -> LoginResponse:
    await _rate_limit(f"register:{current_request_meta().ip_address}", 5, 3600)
    role_id = (await session.execute(select(Role.id).where(Role.name == "patient"))).scalar_one()
    user = User(email=body.email.lower(), hashed_password=hash_password(body.password), role_id=role_id)
    session.add(user)
    try:
        await session.flush()
    except IntegrityError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "account cannot be created with these details") from exc

    # The new patient becomes the RLS principal for the rest of this transaction.
    await bind_rls_context(session, user.id, "patient")
    dek = await create_patient_dek(session, user.id)
    crypto = get_crypto()
    session.add(
        PatientProfile(
            user_id=user.id,
            full_name_enc=crypto.encrypt_field(dek, user.id, "full_name", body.full_name),
            preferred_language=body.preferred_language,
        )
    )
    await session.flush()
    await write_audit(
        session, actor_id=user.id, actor_role="patient", action="PATIENT_REGISTERED",
        resource_type="user", resource_id=user.id,
    )
    expires = await _issue_session(response, user.id, "patient", ["pwd"])
    return LoginResponse(status="authenticated", role="patient", user_id=user.id, access_expires_at=expires)


# ── password step ────────────────────────────────────────────────────────────
async def _record_failure(user: User | None, email: str) -> None:
    async with maint_sessionmaker()() as s:
        async with s.begin():
            payload: dict = {"email_domain": email.split("@")[-1]}
            if user is not None:
                attempts = user.failed_attempts + 1
                locked_until = None
                if attempts >= MAX_FAILED_ATTEMPTS:
                    minutes = min(2 ** (attempts - MAX_FAILED_ATTEMPTS), MAX_LOCK_MINUTES)  # 1,2,4,8… capped 24h
                    locked_until = datetime.now(UTC) + timedelta(minutes=minutes)
                    payload["locked_minutes"] = minutes
                await s.execute(
                    update(User).where(User.id == user.id).values(failed_attempts=attempts, locked_until=locked_until)
                )
                payload["attempts"] = attempts
            await write_audit(
                s,
                actor_id=user.id if user else None,
                actor_role="anonymous",
                action="LOGIN_FAILED",
                resource_type="user",
                resource_id=user.id if user else None,
                payload=payload,
                severity="warning" if user and user.failed_attempts + 1 >= MAX_FAILED_ATTEMPTS else "info",
            )


@router.post("/login", response_model=LoginResponse)
async def login(body: LoginRequest, response: Response, session: AsyncSession = Depends(get_anon_db)) -> LoginResponse:
    meta = current_request_meta()
    await _rate_limit(f"login:ip:{meta.ip_address}", 20, 60)
    email = body.email.lower()
    row = (
        await session.execute(select(User, Role.name).join(Role, Role.id == User.role_id).where(User.email == email))
    ).one_or_none()
    user, role_name = (row[0], row[1]) if row else (None, None)

    if user is not None and user.locked_until and user.locked_until > datetime.now(UTC):
        verify_password(body.password, None)  # equalise timing
        raise HTTPException(status.HTTP_423_LOCKED, "account temporarily locked; try again later")

    ok = verify_password(body.password, user.hashed_password if user else None)
    if not ok or user is None or not user.is_active:
        await _record_failure(user, email)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")

    values: dict = {"failed_attempts": 0, "locked_until": None}
    if password_needs_rehash(user.hashed_password):
        values["hashed_password"] = hash_password(body.password)
    await session.execute(update(User).where(User.id == user.id).values(**values))

    assert role_name is not None
    if role_name in ROLES_REQUIRING_TOTP or user.totp_enabled:
        pending = create_mfa_pending_token(user.id, role_name)
        response.set_cookie(
            MFA_COOKIE, pending.token, max_age=get_settings().mfa_pending_ttl_seconds, path=AUTH_COOKIE_PATH,
            **_cookie_kwargs(),
        )
        response.headers["X-MFA-Token"] = pending.token  # for non-browser clients
        st = "mfa_required" if user.totp_enabled else "mfa_enrollment_required"
        return LoginResponse(status=st, role=role_name, user_id=user.id)  # type: ignore[arg-type]

    await write_audit(session, actor_id=user.id, actor_role=role_name, action="LOGIN_SUCCESS",
                      resource_type="user", resource_id=user.id, payload={"amr": ["pwd"]})
    expires = await _issue_session(response, user.id, role_name, ["pwd"])
    return LoginResponse(status="authenticated", role=role_name, user_id=user.id, access_expires_at=expires)  # type: ignore[arg-type]


# ── TOTP step ────────────────────────────────────────────────────────────────
async def _pending_principal(request: Request) -> tuple[User, str]:
    token = request.headers.get("x-mfa-token") or request.cookies.get(MFA_COOKIE)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "MFA session missing; log in again")
    try:
        claims = decode_token(token, "mfa_pending")
    except TokenError as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "MFA session expired; log in again") from exc
    loaded = await load_user_with_role(uuid.UUID(claims["sub"]))
    if loaded is None or not loaded[0].is_active or loaded[1] != claims["role"]:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "MFA session invalid")
    return loaded


@router.post("/totp/enroll", response_model=TotpEnrollResponse)
async def totp_enroll(request: Request) -> TotpEnrollResponse:
    """Available during an MFA-pending login, or to a fully authenticated patient opting in."""
    pending_token = request.headers.get("x-mfa-token") or request.cookies.get(MFA_COOKIE)
    if pending_token:
        user, role = await _pending_principal(request)
    else:
        principal = await get_principal(request)
        loaded = await load_user_with_role(principal.user_id)
        assert loaded is not None
        user, role = loaded
    if user.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "TOTP already enabled")
    secret = generate_totp_secret()
    codes, hashes = generate_backup_codes()
    async with maint_sessionmaker()() as s:
        async with s.begin():
            await s.execute(
                update(User).where(User.id == user.id).values(
                    totp_secret_enc=get_crypto().encrypt_system("totp", user.id, secret),
                    totp_backup_codes=hashes,
                )
            )
            await write_audit(s, actor_id=user.id, actor_role=role, action="TOTP_ENROLLMENT_STARTED",
                              resource_type="user", resource_id=user.id)
    return TotpEnrollResponse(provisioning_uri=totp_provisioning_uri(secret, user.email), secret=secret, backup_codes=codes)


@router.post("/totp/verify", response_model=LoginResponse)
async def totp_verify(body: TotpVerifyRequest, request: Request, response: Response) -> LoginResponse:
    user, role = await _pending_principal(request)
    await _rate_limit(f"totp:{user.id}", 5, 300)
    if user.totp_secret_enc is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "enroll TOTP first")
    secret = get_crypto().decrypt_system("totp", user.id, user.totp_secret_enc)

    method = "totp"
    remaining_codes: list[str] | None = None
    if body.code:
        ok = await verify_totp(get_redis(), user.id, secret, body.code)
    elif body.backup_code and user.totp_enabled:
        remaining_codes = consume_backup_code(body.backup_code, list(user.totp_backup_codes))
        ok = remaining_codes is not None
        method = "backup_code"
    else:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "provide code or backup_code")

    async with maint_sessionmaker()() as s:
        async with s.begin():
            if not ok:
                await write_audit(s, actor_id=user.id, actor_role=role, action="MFA_FAILED",
                                  resource_type="user", resource_id=user.id, payload={"method": method},
                                  severity="warning")
            else:
                values: dict = {"totp_enabled": True}
                if remaining_codes is not None:
                    values["totp_backup_codes"] = remaining_codes
                await s.execute(update(User).where(User.id == user.id).values(**values))
                await write_audit(s, actor_id=user.id, actor_role=role, action="LOGIN_SUCCESS",
                                  resource_type="user", resource_id=user.id,
                                  payload={"amr": ["pwd", "totp"], "method": method,
                                           "first_enrollment": not user.totp_enabled})
    if not ok:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid verification code")
    expires = await _issue_session(response, user.id, role, ["pwd", "totp"])
    return LoginResponse(status="authenticated", role=role, user_id=user.id, access_expires_at=expires)  # type: ignore[arg-type]


# ── refresh / logout / me ────────────────────────────────────────────────────
@router.post("/refresh", response_model=LoginResponse)
async def refresh(request: Request, response: Response) -> LoginResponse:
    token = request.cookies.get(REFRESH_COOKIE) or request.headers.get("x-refresh-token")
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "no refresh token")
    store = RefreshTokenStore(get_redis())
    try:
        result = await store.rotate(token)
    except RefreshTokenReuseDetected as exc:
        await write_audit_independent(
            actor_id=uuid.UUID(exc.user_id), actor_role="unknown", action="REFRESH_TOKEN_REUSE_DETECTED",
            resource_type="token_family", resource_id=exc.family_id[:64], severity="high",
            payload={"response": "family_revoked"},
        )
        clear_session_cookies(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "session revoked; please sign in again") from exc
    except RefreshTokenError as exc:
        clear_session_cookies(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid refresh token") from exc

    loaded = await load_user_with_role(result.user_id)
    if loaded is None or not loaded[0].is_active or loaded[1] != result.role:
        await store.revoke_token_family(result.token)
        clear_session_cookies(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "account no longer valid")
    access = create_access_token(result.user_id, result.role, result.amr)
    set_session_cookies(response, access.token, result.token)
    response.headers["X-Access-Token-Expires"] = access.expires_at.isoformat()
    return LoginResponse(status="authenticated", role=result.role, user_id=result.user_id,  # type: ignore[arg-type]
                         access_expires_at=access.expires_at)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, response: Response) -> Response:
    redis = get_redis()
    refresh_token = request.cookies.get(REFRESH_COOKIE) or request.headers.get("x-refresh-token")
    if refresh_token:
        await RefreshTokenStore(redis).revoke_token_family(refresh_token)
    try:
        principal = await get_principal(request)
        await deny_access_jti(redis, principal.jti, principal.token_exp)
        await write_audit_independent(actor_id=principal.user_id, actor_role=principal.role, action="LOGOUT",
                                      resource_type="user", resource_id=principal.user_id)
    except HTTPException:
        pass
    response.status_code = status.HTTP_204_NO_CONTENT
    clear_session_cookies(response)
    return response


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
async def logout_everywhere(response: Response, principal: Principal = Depends(get_principal)) -> Response:
    redis = get_redis()
    n = await RefreshTokenStore(redis).revoke_all_for_user(principal.user_id)
    await deny_access_jti(redis, principal.jti, principal.token_exp)
    await write_audit_independent(actor_id=principal.user_id, actor_role=principal.role, action="LOGOUT_ALL",
                                  resource_type="user", resource_id=principal.user_id, payload={"families": n})
    response.status_code = status.HTTP_204_NO_CONTENT
    clear_session_cookies(response)
    return response


@router.get("/me", response_model=MeResponse)
async def me(principal: Principal = Depends(get_principal)) -> MeResponse:
    return MeResponse(user_id=principal.user_id, email=principal.email, role=principal.role,  # type: ignore[arg-type]
                      totp_enabled=principal.totp_enabled, amr=list(principal.amr))
