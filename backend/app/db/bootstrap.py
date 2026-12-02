"""Schema bootstrap shared by the Alembic migration and the test-suite.

Runs as ``pillsync_owner``: verifies pgvector version, creates tables from the
SQLAlchemy metadata, then applies RLS policies, ledger triggers and privileges.
"""
from __future__ import annotations

from pathlib import Path

from sqlalchemy import Connection, text
from sqlalchemy.ext.asyncio import AsyncConnection
from sqlalchemy.util import await_only

from app.models.models import Base

SQL_DIR = Path(__file__).parent / "sql"


def _version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split(".") if p.isdigit())


def assert_pgvector_version(conn: Connection, minimum: str) -> str:
    conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
    installed = conn.execute(text("SELECT extversion FROM pg_extension WHERE extname = 'vector'")).scalar_one()
    if _version_tuple(installed) < _version_tuple(minimum):
        raise RuntimeError(
            f"pgvector {installed} is installed but >= {minimum} is required. "
            "Upgrade the extension (ALTER EXTENSION vector UPDATE) or the database image."
        )
    return installed


def _exec_script(conn: Connection, sql: str) -> None:
    """Execute a multi-statement script (dollar-quoted bodies included) via the raw asyncpg driver."""
    raw = conn.connection.driver_connection  # asyncpg.Connection
    await_only(raw.execute(sql))


def apply_schema_sync(conn: Connection, min_pgvector: str) -> None:
    assert_pgvector_version(conn, min_pgvector)
    Base.metadata.create_all(conn)
    _exec_script(conn, (SQL_DIR / "rls_and_triggers.sql").read_text(encoding="utf-8"))


async def apply_schema(conn: AsyncConnection, min_pgvector: str) -> None:
    await conn.run_sync(apply_schema_sync, min_pgvector)
