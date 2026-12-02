"""Async Alembic environment. Migrations always run as pillsync_owner (OWNER_DATABASE_URL)."""
import asyncio
import os

from alembic import context
from sqlalchemy import Connection
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.models.models import Base

target_metadata = Base.metadata


def _url() -> str:
    url = os.environ.get("OWNER_DATABASE_URL")
    if not url:
        raise RuntimeError("OWNER_DATABASE_URL must be set to run migrations")
    return url


def _run(conn: Connection) -> None:
    context.configure(connection=conn, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    engine = create_async_engine(_url(), poolclass=NullPool)
    async with engine.connect() as conn:
        await conn.run_sync(_run)
    await engine.dispose()


if context.is_offline_mode():
    raise RuntimeError("Offline mode is not supported: RLS bootstrap needs a live connection.")
asyncio.run(run_migrations_online())
