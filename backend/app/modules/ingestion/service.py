"""Batch ingestion: validate each event independently, store the valid ones.

This module only validates and stores data. It never executes, evaluates or fetches anything
derived from event content (no shell, no templates, no outbound requests).
"""

from typing import Any

import structlog
from pydantic import ValidationError
from pymongo.errors import PyMongoError

from app.common.ids import parse_object_id
from app.common.ratelimit import RateLimiter
from app.core.config import Settings
from app.core.errors import PayloadTooLargeError, TooManyRequestsError
from app.modules.events.schemas import EventIn
from app.modules.events.service import EventsService
from app.modules.ingestion.principal import IngestPrincipal
from app.modules.ingestion.schemas import FieldError, IngestError, IngestRequest, IngestResult
from app.modules.sources.repository import SourcesRepository

MAX_REPORTED_ERRORS = 100
_logger = structlog.get_logger(__name__)


class IngestionService:
    def __init__(
        self,
        settings: Settings,
        events: EventsService,
        limiter: RateLimiter,
        sources: SourcesRepository | None = None,
    ) -> None:
        self._settings = settings
        self._events = events
        self._limiter = limiter
        self._sources = sources

    async def _note(self, source_id: str | None, **counts: Any) -> None:
        """Per-source health counters. Best effort: bookkeeping never fails an ingest."""
        if source_id is None or self._sources is None:
            return
        try:
            await self._sources.record_batch(parse_object_id(source_id), **counts)
        except PyMongoError:
            _logger.warning("source.metrics_failed", exc_info=True)

    async def ingest(self, request: IngestRequest, principal: IngestPrincipal) -> IngestResult:
        key = principal.key
        source_id = key.source_id
        # Sources saved before Day 14 may hold upper-case entries; events are always lower-case.
        allowed = (
            frozenset(str(a).lower() for a in principal.source["allowed_apps"])
            if principal.source
            else frozenset()
        )
        total = len(request.events)
        if total > self._settings.ingest_max_batch_size:
            raise PayloadTooLargeError(
                f"A batch may contain at most {self._settings.ingest_max_batch_size} events."
            )
        retry_after = self._limiter.check(key.id, cost=total)
        if retry_after is not None:
            await self._note(source_id, rate_limited=True)
            raise TooManyRequestsError("Ingestion rate limit exceeded.", retry_after=retry_after)

        valid: list[EventIn] = []
        valid_indices: list[int] = []
        errors: list[IngestError] = []
        rejected = 0
        for index, raw in enumerate(request.events):
            try:
                event = EventIn.model_validate(raw)
                if allowed and event.source_app not in allowed:
                    rejected += 1
                    if len(errors) < MAX_REPORTED_ERRORS:
                        errors.append(
                            IngestError(
                                index=index,
                                errors=[
                                    FieldError(
                                        loc=["source_app"],
                                        msg="source_app is not permitted for this source",
                                    )
                                ],
                            )
                        )
                    continue
                valid.append(event)
                valid_indices.append(index)
            except ValidationError as exc:
                rejected += 1
                if len(errors) < MAX_REPORTED_ERRORS:
                    # Location and message only: submitted values are never echoed back.
                    errors.append(
                        IngestError(
                            index=index,
                            errors=[
                                FieldError(loc=[*map(_loc_part, e["loc"])], msg=e["msg"])
                                for e in exc.errors()
                            ],
                        )
                    )
        outcome = await self._events.store_batch(valid, source_key_id=key.id, source_id=source_id)
        for position in outcome.failed:
            if len(errors) < MAX_REPORTED_ERRORS:
                errors.append(
                    IngestError(
                        index=valid_indices[position],
                        errors=[
                            FieldError(loc=[], msg="not stored (storage error); safe to retry")
                        ],
                    )
                )
        await self._note(
            source_id,
            accepted=outcome.inserted,
            duplicates=outcome.duplicates,
            rejected=rejected,
            failed=len(outcome.failed),
        )
        return IngestResult(
            accepted=outcome.inserted,
            duplicates=outcome.duplicates,
            rejected=rejected,
            failed=len(outcome.failed),
            errors=errors,
            errors_truncated=rejected + len(outcome.failed) > len(errors),
        )


def _loc_part(part: str | int) -> str | int:
    return part if isinstance(part, int) else str(part)
