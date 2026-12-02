"""Initial PillSync v3.0 schema: 12 tables, HNSW + GIN indexes, RLS, audit ledger.

Revision ID: 0001_initial
Revises:
Create Date: 2026-12-02
"""
import os

from alembic import op

from app.db.bootstrap import apply_schema_sync

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    apply_schema_sync(op.get_bind(), os.environ.get("MIN_PGVECTOR_VERSION", "0.8.7"))


def downgrade() -> None:
    # Destroying a HIPAA audit ledger must never be a one-command operation.
    raise RuntimeError("Downgrade of the initial schema is intentionally disabled.")
