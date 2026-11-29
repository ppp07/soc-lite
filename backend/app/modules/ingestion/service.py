"""Batch ingestion: validate each event independently, store the valid ones.

This module only validates and stores data. It never executes, evaluates or fetches anything
derived from event content (no shell, no templates, no outbound requests).
"""

from pydantic import ValidationError

from app.common.ratelimit import RateLimiter
from app.core.config import Settings
from app.core.errors import PayloadTooLargeError, TooManyRequestsError
from app.modules.api_keys.schemas import ApiKeyRecord
from app.modules.events.schemas import EventIn
from app.modules.events.service import EventsService
from app.modules.ingestion.schemas import FieldError, IngestError, IngestRequest, IngestResult

MAX_REPORTED_ERRORS = 100


class IngestionService:
    def __init__(self, settings: Settings, events: EventsService, limiter: RateLimiter) -> None:
        self._settings = settings
        self._events = events
        self._limiter = limiter

    async def ingest(self, request: IngestRequest, principal: ApiKeyRecord) -> IngestResult:
        total = len(request.events)
        if total > self._settings.ingest_max_batch_size:
            raise PayloadTooLargeError(
                f"A batch may contain at most {self._settings.ingest_max_batch_size} events."
            )
        retry_after = self._limiter.check(principal.id, cost=total)
        if retry_after is not None:
            raise TooManyRequestsError("Ingestion rate limit exceeded.", retry_after=retry_after)

        valid: list[EventIn] = []
        valid_indices: list[int] = []
        errors: list[IngestError] = []
        rejected = 0
        for index, raw in enumerate(request.events):
            try:
                valid.append(EventIn.model_validate(raw))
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
        outcome = await self._events.store_batch(valid, source_key_id=principal.id)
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
