"""Missed-dose detector and caregiver escalation worker.

Runs as ``pillsync_maint`` (BYPASSRLS) because it scans all tenants; it is a separate
process with no network listener. Usage:  python -m app.services.adherence_worker
"""
from __future__ import annotations

import asyncio
import logging
import signal
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from croniter import croniter
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.core.database import maint_sessionmaker
from app.models.models import AdherenceLog, ConsentGrant, DosageSchedule, Medication
from app.repositories.audit_repository import write_audit
from app.services.notification_service import get_notifier

log = logging.getLogger("pillsync.worker")
GRACE = timedelta(minutes=45)
LOOKBACK = timedelta(hours=6)
TICK_SECONDS = 60


def due_occurrences(cron: str, tz: str, start: datetime, end: datetime) -> list[datetime]:
    zone = ZoneInfo(tz)
    it = croniter(cron, start.astimezone(zone))
    out = []
    while True:
        nxt: datetime = it.get_next(datetime)
        if nxt > end.astimezone(zone):
            return out
        out.append(nxt.astimezone(UTC))


async def scan_once(now: datetime | None = None) -> int:
    now = now or datetime.now(UTC)
    window_start, window_end = now - LOOKBACK, now - GRACE
    escalated = 0
    async with maint_sessionmaker()() as session:
        async with session.begin():
            rows = (
                await session.execute(
                    select(DosageSchedule, Medication)
                    .join(Medication, Medication.id == DosageSchedule.medication_id)
                    .where(
                        DosageSchedule.is_active.is_(True),
                        DosageSchedule.start_date <= now.date(),
                        (DosageSchedule.end_date.is_(None)) | (DosageSchedule.end_date >= window_start.date()),
                        Medication.verification_status == "verified",
                    )
                )
            ).all()
    # One short transaction per escalation: the audit-chain advisory lock is held only briefly.
    for sched, med in rows:
        for due in due_occurrences(sched.cron_expression, sched.timezone, window_start, window_end):
            async with maint_sessionmaker()() as session:
                async with session.begin():
                    stmt = (
                        insert(AdherenceLog)
                        .values(schedule_id=sched.id, patient_id=sched.patient_id, scheduled_for=due,
                                status="missed", escalation_sent=True)
                        .on_conflict_do_nothing(constraint="uq_adh_dose")
                        .returning(AdherenceLog.id)
                    )
                    inserted = (await session.execute(stmt)).first()
                    if inserted is None:
                        continue  # dose already logged (taken/skipped/snoozed) or already escalated
                    caregivers = (
                        await session.execute(
                            select(ConsentGrant.grantee_user_id).where(
                                ConsentGrant.patient_id == sched.patient_id,
                                ConsentGrant.grantee_role == "caregiver",
                                ConsentGrant.status == "active",
                                ConsentGrant.purpose_scope.contains(["view_adherence"]),
                            )
                        )
                    ).scalars().all()
                    await get_notifier().notify_users(
                        [sched.patient_id, *[c for c in caregivers if c]],
                        kind="missed_dose",
                        title="Missed dose",
                        body=f"A scheduled dose of {med.drug_name} {med.dosage_strength} was not logged.",
                        severity="warning",
                        data={"patient_id": str(sched.patient_id), "schedule_id": str(sched.id),
                              "scheduled_for": due.isoformat()},
                    )
                    await write_audit(session, actor_id=None, actor_role="system", action="MISSED_DOSE_ESCALATED",
                                      resource_type="adherence_log", resource_id=inserted[0],
                                      payload={"caregivers_notified": len(caregivers)}, severity="warning")
                    escalated += 1
    return escalated


async def run_forever() -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows
            pass
    while not stop.is_set():
        try:
            n = await scan_once()
            if n:
                log.info("escalated %d missed doses", n)
        except Exception:
            log.exception("adherence scan failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=TICK_SECONDS)
        except TimeoutError:
            pass


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_forever())
