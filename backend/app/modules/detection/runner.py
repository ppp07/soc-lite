"""Running detection outside a request: the optional in-process interval loop and the CLI.

Both go through the same ``DetectionService.run`` as the API, so behaviour (and
deduplication) is identical however a run is triggered. Overlapping runs inside one process
are prevented with the shared lock; across processes the unique alert fingerprint is the guard.
"""

import asyncio
from collections.abc import Awaitable, Callable

import structlog
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.db.client import Document
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository, RuleConfigRepository
from app.modules.detection.service import DetectionService, RulesService
from app.modules.events.repository import EventsRepository
from app.modules.geoip import shared_resolver

_logger = structlog.get_logger(__name__)


def build_detection_service(
    settings: Settings, database: AsyncDatabase[Document]
) -> DetectionService:
    rules = RulesService(RuleConfigRepository(database), AuditService(AuditRepository(database)))
    return DetectionService(
        settings,
        EventsRepository(database),
        AlertsRepository(database),
        rules,
        shared_resolver(settings.geoip_db_path),
    )


async def run_periodically(
    service: DetectionService,
    interval_seconds: int,
    lock: asyncio.Lock,
    on_alerts: Callable[[], None] | None = None,
    after_run: Callable[[], Awaitable[None]] | None = None,
) -> None:
    """Run detection every ``interval_seconds`` until cancelled. Failures never kill the loop."""
    while True:
        await asyncio.sleep(interval_seconds)
        if lock.locked():
            continue  # a manual run is in flight; try again next tick
        try:
            async with lock:
                summary = await service.run()
            if on_alerts is not None and summary.alerts_created + summary.alerts_updated > 0:
                on_alerts()
            if after_run is not None:
                await after_run()  # e.g. incident grouping; its own failures are contained
        except asyncio.CancelledError:
            raise
        except Exception:
            _logger.error("detection.periodic_run_failed", exc_info=True)
