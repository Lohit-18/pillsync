"""Zero-trust authentication primitives.

* argon2id password hashing (constant-time dummy verify for unknown accounts)
* RS256 access tokens with ``kid``/``jti``/``amr``; Redis ``jti`` denylist for logout
* Opaque refresh tokens with rotation and family-wide revocation on reuse (atomic Lua)
* TOTP (RFC 6238) with replay cache + 8 argon2-hashed single-use recovery codes
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Literal

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives import serialization
from redis.asyncio import Redis

from app.core.config import get_settings

# ── Passwords ────────────────────────────────────────────────────────────────
_ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2, hash_len=32, salt_len=16)
_DUMMY_HASH = _ph.hash(secrets.token_urlsafe(24))


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, hashed: str | None) -> bool:
    """Always performs one argon2 verification so timing does not reveal account existence."""
    try:
        return _ph.verify(hashed or _DUMMY_HASH, password) and hashed is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(hashed: str) -> bool:
    try:
        return _ph.check_needs_rehash(hashed)
    except InvalidHashError:
        return False


# ── JWT (RS256) ──────────────────────────────────────────────────────────────
TokenType = Literal["access", "mfa_pending"]


@dataclass(frozen=True)
class JWTKeys:
    private_pem: bytes
    public_pem: bytes
    kid: str


@lru_cache
def get_jwt_keys() -> JWTKeys:
    s = get_settings()
    private_pem = s.jwt_private_key_path.read_bytes()
    public_pem = s.jwt_public_key_path.read_bytes()
    pub = serialization.load_pem_public_key(public_pem)
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return JWTKeys(private_pem, public_pem, hashlib.sha256(der).hexdigest()[:16])


@dataclass(frozen=True)
class IssuedToken:
    token: str
    jti: str
    expires_at: datetime


def _issue(sub: uuid.UUID, role: str, amr: list[str], typ: TokenType, ttl: int) -> IssuedToken:
    s = get_settings()
    keys = get_jwt_keys()
    now = datetime.now(UTC)
    exp = now + timedelta(seconds=ttl)
    jti = str(uuid.uuid4())
    claims = {
        "iss": s.jwt_issuer,
        "aud": s.jwt_audience,
        "sub": str(sub),
        "role": role,
        "amr": amr,
        "typ": typ,
        "jti": jti,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(claims, keys.private_pem, algorithm="RS256", headers={"kid": keys.kid})
    return IssuedToken(token, jti, exp)


def create_access_token(user_id: uuid.UUID, role: str, amr: list[str]) -> IssuedToken:
    return _issue(user_id, role, amr, "access", get_settings().access_token_ttl_seconds)


def create_mfa_pending_token(user_id: uuid.UUID, role: str) -> IssuedToken:
    return _issue(user_id, role, ["pwd"], "mfa_pending", get_settings().mfa_pending_ttl_seconds)


class TokenError(Exception):
    pass


def decode_token(token: str, expected_typ: TokenType) -> dict:
    s = get_settings()
    keys = get_jwt_keys()
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise TokenError("malformed token") from exc
    if header.get("alg") != "RS256" or header.get("kid") != keys.kid:
        raise TokenError("unknown signing key")
    try:
        claims = jwt.decode(
            token,
            keys.public_pem,
            algorithms=["RS256"],
            audience=s.jwt_audience,
            issuer=s.jwt_issuer,
            options={"require": ["exp", "iat", "nbf", "sub", "jti", "aud", "iss"]},
            leeway=5,
        )
    except jwt.PyJWTError as exc:
        raise TokenError("invalid token") from exc
    if claims.get("typ") != expected_typ:
        raise TokenError("wrong token type")
    return claims


async def deny_access_jti(redis: Redis, jti: str, expires_at: datetime) -> None:
    ttl = max(1, int((expires_at - datetime.now(UTC)).total_seconds()) + 5)
    await redis.set(f"jti:deny:{jti}", "1", ex=ttl)


async def is_access_jti_denied(redis: Redis, jti: str) -> bool:
    return bool(await redis.exists(f"jti:deny:{jti}"))


# ── Refresh tokens: rotation + reuse detection ───────────────────────────────
class RefreshTokenError(Exception):
    pass


class RefreshTokenReuseDetected(RefreshTokenError):
    def __init__(self, family_id: str, user_id: str) -> None:
        super().__init__("refresh token reuse detected; family revoked")
        self.family_id = family_id
        self.user_id = user_id


_ROTATE_LUA = """
-- KEYS[1] = rt:{token_id}   KEYS[2] = rtfam:{family}
if redis.call('EXISTS', KEYS[2]) == 0 then return -2 end
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
if redis.call('HGET', KEYS[1], 'used') == '1' then
  redis.call('DEL', KEYS[2])
  return -1
end
redis.call('HSET', KEYS[1], 'used', '1')
return 1
"""


@dataclass(frozen=True)
class RefreshResult:
    user_id: uuid.UUID
    role: str
    amr: list[str]
    token: str


class RefreshTokenStore:
    def __init__(self, redis: Redis) -> None:
        self.redis = redis
        self.ttl = get_settings().refresh_token_ttl_seconds
        self._rotate = redis.register_script(_ROTATE_LUA)

    @staticmethod
    def _hash(secret: str) -> str:
        return hmac.new(get_settings().server_hmac_key, secret.encode(), hashlib.sha256).hexdigest()

    @staticmethod
    def _parse(token: str) -> tuple[str, str, str]:
        parts = token.split(".")
        if len(parts) != 3 or not all(parts):
            raise RefreshTokenError("malformed refresh token")
        return parts[0], parts[1], parts[2]

    async def issue(self, user_id: uuid.UUID, role: str, amr: list[str], family_id: str | None = None) -> str:
        new_family = family_id is None
        family_id = family_id or secrets.token_urlsafe(16)
        token_id = secrets.token_urlsafe(16)
        secret = secrets.token_urlsafe(32)
        pipe = self.redis.pipeline(transaction=True)
        pipe.hset(
            f"rt:{token_id}",
            mapping={
                "family": family_id,
                "user": str(user_id),
                "role": role,
                "amr": ",".join(amr),
                "secret": self._hash(secret),
                "used": "0",
            },
        )
        pipe.expire(f"rt:{token_id}", self.ttl)
        if new_family:
            pipe.set(f"rtfam:{family_id}", str(user_id), ex=self.ttl)
            pipe.sadd(f"rtuser:{user_id}", family_id)
            pipe.expire(f"rtuser:{user_id}", self.ttl)
        await pipe.execute()
        return f"{family_id}.{token_id}.{secret}"

    async def rotate(self, token: str) -> RefreshResult:
        family_id, token_id, secret = self._parse(token)
        record = await self.redis.hgetall(f"rt:{token_id}")
        if not record or record.get("family") != family_id:
            raise RefreshTokenError("unknown refresh token")
        if not hmac.compare_digest(record["secret"], self._hash(secret)):
            raise RefreshTokenError("refresh token signature mismatch")
        status = int(await self._rotate(keys=[f"rt:{token_id}", f"rtfam:{family_id}"]))
        if status == -1:
            raise RefreshTokenReuseDetected(family_id, record["user"])
        if status == -2:
            raise RefreshTokenError("refresh token family revoked")
        if status == 0:
            raise RefreshTokenError("refresh token expired")
        amr = [a for a in record.get("amr", "").split(",") if a]
        new_token = await self.issue(uuid.UUID(record["user"]), record["role"], amr, family_id=family_id)
        return RefreshResult(uuid.UUID(record["user"]), record["role"], amr, new_token)

    async def revoke_token_family(self, token: str) -> None:
        try:
            family_id, _, _ = self._parse(token)
        except RefreshTokenError:
            return
        await self.redis.delete(f"rtfam:{family_id}")

    async def revoke_all_for_user(self, user_id: uuid.UUID) -> int:
        families = await self.redis.smembers(f"rtuser:{user_id}")
        if families:
            await self.redis.delete(*[f"rtfam:{f}" for f in families])
        await self.redis.delete(f"rtuser:{user_id}")
        return len(families)


# ── TOTP 2FA ─────────────────────────────────────────────────────────────────
TOTP_ISSUER = "PillSync"
_BACKUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def generate_totp_secret() -> str:
    return pyotp.random_base32(length=32)


def totp_provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=TOTP_ISSUER)


async def verify_totp(redis: Redis, user_id: uuid.UUID, secret: str, code: str) -> bool:
    """Accept ±1 step (30 s) of skew; each accepted time-step is single-use (replay cache)."""
    code = code.strip().replace(" ", "")
    if not (len(code) == 6 and code.isdigit()):
        return False
    totp = pyotp.TOTP(secret)
    now = datetime.now(UTC)
    for offset in (-1, 0, 1):
        at = now + timedelta(seconds=30 * offset)
        if hmac.compare_digest(totp.at(at), code):
            counter = int(at.timestamp()) // 30
            fresh = await redis.set(f"totp:used:{user_id}:{counter}", "1", nx=True, ex=120)
            return bool(fresh)
    return False


def generate_backup_codes(n: int = 8) -> tuple[list[str], list[str]]:
    """Returns (plaintext codes shown once, argon2 hashes to persist)."""
    plain = []
    for _ in range(n):
        raw = "".join(secrets.choice(_BACKUP_ALPHABET) for _ in range(10))
        plain.append(f"{raw[:5]}-{raw[5:]}")
    return plain, [_ph.hash(c) for c in plain]


def consume_backup_code(code: str, hashes: list[str]) -> list[str] | None:
    """Returns the remaining hash list if ``code`` matched one (which is removed), else None."""
    normalized = code.strip().upper()
    for i, h in enumerate(hashes):
        try:
            if _ph.verify(h, normalized):
                return hashes[:i] + hashes[i + 1 :]
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            continue
    return None


# ── HMAC helpers (OTP pepper, signatures) ────────────────────────────────────
def hmac_hex(*parts: str) -> str:
    msg = "\x1f".join(parts).encode()
    return hmac.new(get_settings().server_hmac_key, msg, hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
