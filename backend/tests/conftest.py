"""Security-suite fixtures. Requires a live PostgreSQL (pgvector) + Redis, e.g.:

    docker compose up -d postgres redis
    TEST_OWNER_DATABASE_URL=postgresql+asyncpg://pillsync_owner:...@localhost:5432/pillsync_test \
    TEST_APP_DATABASE_URL=postgresql+asyncpg://pillsync_app:...@localhost:5432/pillsync_test \
    TEST_MAINT_DATABASE_URL=postgresql+asyncpg://pillsync_maint:...@localhost:5432/pillsync_test \
    TEST_REDIS_URL=redis://:...@localhost:6379/15 pytest -q

The test database must already have the three roles (infra/postgres/00_roles.sh does this).
The schema is dropped and rebuilt at session start. NEVER point these at production.
"""
from __future__ import annotations

import base64
import os
import secrets
import tempfile
import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def _bootstrap_env() -> None:
    required = ("TEST_OWNER_DATABASE_URL", "TEST_APP_DATABASE_URL", "TEST_MAINT_DATABASE_URL", "TEST_REDIS_URL")
    missing = [k for k in required if not os.environ.get(k)]
    if missing:
        pytest.exit(f"security suite needs live services; set {', '.join(missing)}", returncode=2)
    keydir = Path(tempfile.mkdtemp(prefix="pillsync-test-keys-"))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    (keydir / "priv.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))
    (keydir / "pub.pem").write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                                   serialization.PublicFormat.SubjectPublicKeyInfo))
    os.environ.update({
        "ENV": "test",
        "COOKIE_SECURE": "false",
        "CORS_ORIGINS": "http://test",
        "DATABASE_URL": os.environ["TEST_APP_DATABASE_URL"],
        "MAINT_DATABASE_URL": os.environ["TEST_MAINT_DATABASE_URL"],
        "OWNER_DATABASE_URL": os.environ["TEST_OWNER_DATABASE_URL"],
        "REDIS_URL": os.environ["TEST_REDIS_URL"],
        "MASTER_KEK_B64": base64.b64encode(secrets.token_bytes(32)).decode(),
        "SERVER_HMAC_KEY_B64": base64.b64encode(secrets.token_bytes(32)).decode(),
        "JWT_PRIVATE_KEY_PATH": str(keydir / "priv.pem"),
        "JWT_PUBLIC_KEY_PATH": str(keydir / "pub.pem"),
        "EMBEDDING_BACKEND": "hashing",
        "RERANKER_BACKEND": "passthrough",
        "LLM_BACKEND": "extractive",
        "MIN_PGVECTOR_VERSION": os.environ.get("MIN_PGVECTOR_VERSION", "0.8.0"),
    })


_bootstrap_env()

import httpx  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import NullPool  # noqa: E402

from app.core.config import get_settings  # noqa: E402
from app.core.crypto_service import create_patient_dek, get_crypto  # noqa: E402
from app.core.redis_client import get_redis  # noqa: E402
from app.core.security import create_access_token, hash_password  # noqa: E402
from app.db.bootstrap import apply_schema  # noqa: E402
from app.main import app  # noqa: E402
from app.models.models import Base, ConsentGrant, PatientProfile, Role, User  # noqa: E402

STAFF_AMR = ["pwd", "totp"]


@pytest.fixture(scope="session")
async def owner_engine() -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine(get_settings().owner_database_url, poolclass=NullPool)
    async with engine.begin() as conn:
        for table in reversed(Base.metadata.sorted_tables):
            await conn.execute(text(f'DROP TABLE IF EXISTS "{table.name}" CASCADE'))
        await apply_schema(conn, get_settings().min_pgvector_version)
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        async with s.begin():
            from scripts.seed import ROLE_PERMISSIONS, DDI_RULES
            from sqlalchemy.dialects.postgresql import insert
            from app.models.models import DDIInteractionRule

            for name, perms in ROLE_PERMISSIONS.items():
                await s.execute(insert(Role).values(name=name, permissions=perms).on_conflict_do_nothing())
            for a, b, sev, mech, guide in DDI_RULES:
                a, b = sorted((a, b))
                await s.execute(insert(DDIInteractionRule).values(
                    drug_a_generic=a, drug_b_generic=b, severity=sev, mechanism=mech,
                    clinical_guidance=guide, source_reference="test").on_conflict_do_nothing())
    await get_redis().flushdb()
    yield engine
    await engine.dispose()


@pytest.fixture
async def owner_session(owner_engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    async with async_sessionmaker(owner_engine, expire_on_commit=False)() as s:
        yield s


@pytest.fixture
async def client(owner_engine: AsyncEngine) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50000))
    async with httpx.AsyncClient(transport=transport, base_url="http://test",
                                 headers={"X-Requested-With": "PillSync"}) as c:
        yield c


class Factory:
    def __init__(self, engine: AsyncEngine) -> None:
        self.engine = engine

    async def user(self, role: str, *, password: str = "Correct-Horse-9-Battery", with_profile: bool = True,
                   allergies: list[str] | None = None) -> User:
        async with async_sessionmaker(self.engine, expire_on_commit=False)() as s:
            async with s.begin():
                role_id = (await s.execute(text("SELECT id FROM roles WHERE name = :n"), {"n": role})).scalar_one()
                u = User(email=f"{role}-{uuid.uuid4().hex[:10]}@example.com", hashed_password=hash_password(password),
                         role_id=role_id, totp_enabled=role != "patient")
                s.add(u)
                await s.flush()
                if role == "patient" and with_profile:
                    dek = await create_patient_dek(s, u.id)
                    s.add(PatientProfile(
                        user_id=u.id,
                        full_name_enc=get_crypto().encrypt_field(dek, u.id, "full_name", "Test Patient"),
                        blood_group="O+", allergies=allergies or ["penicillin"], chronic_conditions=["asthma"],
                    ))
            return u

    async def consent(self, patient: User, grantee: User, role: str, scope: list[str]) -> ConsentGrant:
        async with async_sessionmaker(self.engine, expire_on_commit=False)() as s:
            async with s.begin():
                g = ConsentGrant(patient_id=patient.id, grantee_user_id=grantee.id, grantee_role=role,
                                 purpose_scope=scope, status="active")
                s.add(g)
            return g

    @staticmethod
    def auth(user: User, role: str) -> dict[str, str]:
        amr = ["pwd"] if role == "patient" else STAFF_AMR
        return {"Authorization": f"Bearer {create_access_token(user.id, role, amr).token}"}


@pytest.fixture
def factory(owner_engine: AsyncEngine) -> Factory:
    return Factory(owner_engine)
