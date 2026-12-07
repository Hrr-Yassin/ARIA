"""Deliver PostgreSQL-backed local review work to the Fedora review worker."""
from __future__ import annotations

import asyncio
from datetime import timedelta
from uuid import UUID

import structlog
from celery import Celery
from sqlalchemy import func, select

from config.settings import settings
from memory.database_models import MissionReviewJob, async_session, engine
from memory.mission_cognition import mission_cognition

QUEUE = "aria.mission.review"
# Keep the existing wire name so messages published before migration keep working.
TASK = "aria.mission.check_objective.v1"
DELIVERY_SECONDS = 30
MAX_DELIVERIES = 8
RELAY_INTERVAL = 1.0
log = structlog.get_logger(__name__)

app = Celery("aria_mission_review", broker=settings.REDIS_URL)
app.conf.update(
    task_default_queue=QUEUE,
    task_serializer="json",
    accept_content=["json"],
    task_ignore_result=True,
    task_publish_retry=False,
    worker_enable_remote_control=False,
    worker_prefetch_multiplier=1,
    broker_connection_retry_on_startup=True,
    broker_transport_options={"global_keyprefix": "aria:mission:", "socket_connect_timeout": 2, "socket_timeout": 2,
                              "visibility_timeout": 60},
)


@app.task(name=TASK, acks_late=True, time_limit=25)
def run_review_job(job_id: str) -> None:
    # Redis supplies a wake-up identifier. A PostgreSQL row supplies every input and the owner.
    if not settings.MISSION_REVIEW_QUEUE_ENABLED or not isinstance(job_id, str) or len(job_id) != 36:
        return
    try:
        if str(UUID(job_id)) != job_id:
            return
    except ValueError:
        return

    async def settle() -> None:
        try:
            async with asyncio.timeout(15):
                await mission_cognition.settle_review_job(job_id)
        except Exception as error:
            # The SQL transaction rolls back. The outbox schedules a bounded redelivery.
            log.warning("local_review_check_interrupted", error_type=type(error).__name__)
        finally:
            await engine.dispose()

    asyncio.run(settle())


async def relay_once() -> int:
    """Lease due rows before publishing. A crash after commit only delays redelivery."""
    async with async_session() as db:
        now = await db.scalar(select(func.now()))
        jobs = (await db.scalars(select(MissionReviewJob).where(MissionReviewJob.available_at <= now)
                                .order_by(MissionReviewJob.available_at, MissionReviewJob.id)
                                .limit(8).with_for_update(skip_locked=True))).all()
        deliveries = []
        for job in jobs:
            exhausted = job.delivery_attempts >= MAX_DELIVERIES
            job.available_at = now + timedelta(seconds=DELIVERY_SECONDS)
            if not exhausted:
                job.delivery_attempts += 1
            deliveries.append((job.id, exhausted))
        if deliveries:
            await db.commit()
    for job_id, exhausted in deliveries:
        try:
            if exhausted:
                async with asyncio.timeout(15):
                    await mission_cognition.settle_review_job(job_id, delivery_exhausted=True)
            else:
                await asyncio.to_thread(app.send_task, TASK, args=(job_id,), expires=DELIVERY_SECONDS * 2)
        except Exception as error:
            log.warning("local_review_delivery_interrupted", error_type=type(error).__name__)
    return len(deliveries)


async def relay_forever() -> None:
    while True:
        try:
            await relay_once()
        except Exception as error:
            log.warning("local_review_outbox_unavailable", error_type=type(error).__name__)
        await asyncio.sleep(RELAY_INTERVAL)
