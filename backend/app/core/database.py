"""Async SQLAlchemy engines with environment-aware pooling.

* ``pillsync_app``   — request path, subject to RLS.
* ``pillsync_maint`` — background worker / erasure, BYPASSRLS (never exposed to requests).
"""
from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import AsyncAdaptedQueuePool, NullPool

from app.core.config import get_settings


def _make_engine(url: str) -> AsyncEngine:
    settings = get_settings()
    if settings.env in ("wsl_dev", "test"):
        return create_async_engine(url, poolclass=NullPool, future=True)
    return create_async_engine(
        url,
        poolclass=AsyncAdaptedQueuePool,
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_pre_ping=True,
        pool_recycle=1800,
        connect_args={"server_settings": {"application_name": "pillsync-api"}},
    )


_app_engine: AsyncEngine | None = None
_maint_engine: AsyncEngine | None = None


def app_engine() -> AsyncEngine:
    global _app_engine
    if _app_engine is None:
        _app_engine = _make_engine(get_settings().database_url)
    return _app_engine


def maint_engine() -> AsyncEngine:
    global _maint_engine
    if _maint_engine is None:
        _maint_engine = _make_engine(get_settings().maint_database_url)
    return _maint_engine


def app_sessionmaker() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(app_engine(), expire_on_commit=False, autoflush=False)


def maint_sessionmaker() -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(maint_engine(), expire_on_commit=False, autoflush=False)


async def bind_rls_context(session: AsyncSession, user_id: uuid.UUID | str | None, role: str) -> None:
    """Transaction-local GUCs read by every RLS policy (equivalent to SET LOCAL, but bind-safe)."""
    await session.execute(
        text(
            "SELECT set_config('app.current_user_id', :uid, true), "
            "set_config('app.current_role', :role, true)"
        ),
        {"uid": str(user_id) if user_id else "", "role": role},
    )


@asynccontextmanager
async def rls_session(user_id: uuid.UUID | str | None, role: str, *, read_only: bool = False) -> AsyncIterator[AsyncSession]:
    """Open a transaction on the RLS-enforced engine with the tenant context bound."""
    async with app_sessionmaker()() as session:
        async with session.begin():
            if read_only:
                await session.execute(text("SET TRANSACTION READ ONLY"))
            await bind_rls_context(session, user_id, role)
            yield session


async def dispose_engines() -> None:
    global _app_engine, _maint_engine
    for eng in (_app_engine, _maint_engine):
        if eng is not None:
            await eng.dispose()
    _app_engine = _maint_engine = None
