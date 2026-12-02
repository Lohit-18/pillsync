"""Writer for the hash-chained audit ledger.

Hashes are computed inside PostgreSQL by the ``trg_audit_chain`` trigger, so no
application code path can forge ``prev_hash``/``row_hash``.
"""
from __future__ import annotations

import json
import uuid
from typing import Any, Literal

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import maint_sessionmaker
from app.middleware.request_context import current_request_meta

Severity = Literal["info", "warning", "high", "critical"]

_INSERT = text(
    """
    SELECT out_seq AS seq_id, out_hash AS row_hash
      FROM append_audit(CAST(:actor_id AS uuid), :actor_role, :action, :severity, :resource_type,
                        :resource_id, CAST(:ip AS inet), :ua, :req, CAST(:payload AS jsonb))
    """
)

_FORBIDDEN_PAYLOAD_KEYS = {
    "password", "otp", "totp", "code", "token", "secret", "content", "question", "phone", "address",
}


def _scrub(payload: dict[str, Any]) -> dict[str, Any]:
    """Audit payloads are summaries: never store secrets or free-text PHI in the ledger."""
    clean: dict[str, Any] = {}
    for k, v in payload.items():
        if k.lower() in _FORBIDDEN_PAYLOAD_KEYS:
            clean[k] = "[redacted]"
        elif isinstance(v, dict):
            clean[k] = _scrub(v)
        else:
            clean[k] = v
    return clean


async def write_audit(
    session: AsyncSession,
    *,
    actor_id: uuid.UUID | None,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str | uuid.UUID | None = None,
    payload: dict[str, Any] | None = None,
    severity: Severity = "info",
) -> tuple[int, str]:
    meta = current_request_meta()
    row = (
        await session.execute(
            _INSERT,
            {
                "actor_id": actor_id,
                "actor_role": actor_role,
                "action": action,
                "severity": severity,
                "resource_type": resource_type,
                "resource_id": str(resource_id) if resource_id is not None else None,
                "ip": meta.ip_address,
                "ua": meta.user_agent,
                "req": meta.request_id,
                "payload": json.dumps(_scrub(payload or {}), default=str, sort_keys=True),
            },
        )
    ).one()
    return int(row.seq_id), str(row.row_hash)


async def write_audit_independent(**kwargs: Any) -> tuple[int, str]:
    """Security events that must persist even if the request's transaction rolls back
    (failed logins, token-reuse detection, authorization denials)."""
    async with maint_sessionmaker()() as session:
        async with session.begin():
            return await write_audit(session, **kwargs)
