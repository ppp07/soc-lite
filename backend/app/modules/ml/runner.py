"""The optional in-process interval loop for ML scoring. Failures never kill the loop."""

import asyncio

import structlog

from app.modules.ml.service import MlScoringService
from app.modules.ml.service_status import MlRuntimeState

_logger = structlog.get_logger(__name__)


async def run_periodically(
    scorer: MlScoringService, interval_seconds: int, state: MlRuntimeState
) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await state.run_locked(scorer)
        except asyncio.CancelledError:
            raise
        except Exception:
            _logger.error("ml.periodic_run_failed", exc_info=True)
