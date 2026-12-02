"""Real-time notifications: Redis pub/sub fan-out to WebSocket clients + optional SMTP email."""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Any

import aiosmtplib
from fastapi import WebSocket

from app.core.config import get_settings
from app.core.redis_client import get_redis

log = logging.getLogger("pillsync.notify")
CHANNEL_PREFIX = "notify:"
_background: set[asyncio.Task] = set()


class Notifier:
    """Publishes to per-user Redis channels so every API worker can deliver to its sockets."""

    async def notify_users(
        self,
        user_ids: Iterable[uuid.UUID],
        *,
        kind: str,
        title: str,
        body: str,
        severity: str = "info",
        data: dict[str, Any] | None = None,
        emails: Iterable[str] = (),
    ) -> int:
        message = json.dumps(
            {
                "id": str(uuid.uuid4()),
                "kind": kind,
                "title": title,
                "body": body,
                "severity": severity,
                "data": data or {},
                "created_at": datetime.now(UTC).isoformat(),
            },
            default=str,
        )
        redis = get_redis()
        delivered = 0
        for uid in {str(u) for u in user_ids}:
            delivered += 1
            await redis.publish(f"{CHANNEL_PREFIX}{uid}", message)
            await redis.lpush(f"inbox:{uid}", message)
            await redis.ltrim(f"inbox:{uid}", 0, 99)
            await redis.expire(f"inbox:{uid}", 30 * 24 * 3600)
        recipients = [e for e in emails if e and not e.endswith("@invalid.pillsync")]
        if recipients:
            task = asyncio.create_task(self._send_email(recipients, title, body))
            _background.add(task)
            task.add_done_callback(_background.discard)
        return delivered

    async def _send_email(self, recipients: list[str], subject: str, body: str) -> None:
        s = get_settings()
        if not s.smtp_host:
            log.info("SMTP not configured; email suppressed (%d recipients)", len(recipients))
            return
        msg = EmailMessage()
        msg["From"] = s.smtp_from
        msg["To"] = s.smtp_from
        msg["Bcc"] = ", ".join(recipients)
        msg["Subject"] = f"[PillSync] {subject}"
        # Bodies are deliberately PHI-minimal: they direct the user to sign in.
        msg.set_content(f"{body}\n\nSign in to PillSync to view details.")
        try:
            await aiosmtplib.send(
                msg,
                hostname=s.smtp_host,
                port=s.smtp_port,
                username=s.smtp_username,
                password=s.smtp_password,
                start_tls=True,
                timeout=15,
            )
        except (aiosmtplib.SMTPException, OSError) as exc:
            log.warning("email delivery failed: %s", exc)


_notifier = Notifier()


def get_notifier() -> Notifier:
    return _notifier


async def read_inbox(user_id: uuid.UUID, limit: int = 50) -> list[dict]:
    items = await get_redis().lrange(f"inbox:{user_id}", 0, limit - 1)
    return [json.loads(i) for i in items]


async def pump_user_channel(websocket: WebSocket, user_id: uuid.UUID) -> None:
    """Forward the user's Redis channel to an accepted WebSocket until it disconnects."""
    pubsub = get_redis().pubsub()
    await pubsub.subscribe(f"{CHANNEL_PREFIX}{user_id}")
    try:
        while True:
            msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=20.0)
            if msg is None:
                await websocket.send_json({"kind": "ping"})
                continue
            await websocket.send_text(msg["data"])
    finally:
        await pubsub.unsubscribe()
        await pubsub.aclose()
