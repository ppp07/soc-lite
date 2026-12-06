"""Event retrieval for human users (viewer and above)."""

import unicodedata
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from app.common.pagination import DEFAULT_LIMIT, MAX_LIMIT
from app.modules.auth.deps import require_role
from app.modules.events.deps import get_events_service
from app.modules.events.repository import EventFilter, prefix_upper_bound
from app.modules.events.schemas import (
    ActionName,
    AppName,
    Category,
    EventDetail,
    EventPage,
    IpString,
    Outcome,
    Severity,
)
from app.modules.events.service import EventsService
from app.modules.users.schemas import Role

router = APIRouter(
    prefix="/events", tags=["events"], dependencies=[Depends(require_role(Role.VIEWER))]
)

Service = Annotated[EventsService, Depends(get_events_service)]

# Filters on ``metadata.*`` (Day 14, ADR-0016 section 4). No index serves them on their own, so
# they need a bounded time window; they are exact or anchored-prefix matches, never a regex.
MAX_METADATA_WINDOW = timedelta(days=7)
# Filters that can only match web events: they imply ``category=web``.
_WEB_ONLY = ("method", "status_code", "status_class", "path", "path_prefix", "host")


def _no_controls(value: str) -> str:
    # Stored metadata strings have control characters replaced, so a filter containing one can
    # never match: say so instead of silently returning nothing.
    if any(unicodedata.category(ch) in {"Cc", "Cf"} for ch in value):
        msg = "must not contain control characters"
        raise ValueError(msg)
    return value


def _upper(value: object) -> object:
    return value.strip().upper() if isinstance(value, str) else value


def _lower(value: object) -> object:
    return value.strip().lower() if isinstance(value, str) else value


Method = Annotated[str, BeforeValidator(_upper), Field(pattern=r"^[A-Z][A-Z0-9_-]{0,31}$")]
Host = Annotated[str, BeforeValidator(_lower), Field(pattern=r"^[a-z0-9._:\[\]-]{1,255}$")]
PathValue = Annotated[str, Field(min_length=1, max_length=2048), AfterValidator(_no_controls)]
UsernameValue = Annotated[str, Field(min_length=1, max_length=128), AfterValidator(_no_controls)]


class EventQuery(BaseModel):
    """Allow-listed query parameters; unknown parameters are rejected (422)."""

    model_config = ConfigDict(extra="forbid")

    severity: list[Severity] = Field(default_factory=list, max_length=5)
    min_severity: Severity | None = None
    category: Category | None = None
    action: ActionName | None = None
    outcome: Outcome | None = None
    source_ip: IpString | None = None
    destination_ip: IpString | None = None
    source_app: AppName | None = None
    # metadata filters
    method: Method | None = None
    status_code: int | None = Field(default=None, ge=100, le=599)
    status_class: int | None = Field(default=None, ge=1, le=5)  # 4 = 400..499
    path: PathValue | None = None
    path_prefix: PathValue | None = None
    host: Host | None = None
    username: UsernameValue | None = None
    start: datetime | None = Field(default=None, alias="from")  # inclusive
    end: datetime | None = Field(default=None, alias="to")  # exclusive
    sort: Literal["-timestamp", "timestamp"] = "-timestamp"
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def _check_range(self) -> "EventQuery":
        for value in (self.start, self.end):
            if value is not None and value.tzinfo is None:
                msg = "'from'/'to' must include a timezone (e.g. 2026-11-29T00:00:00Z)"
                raise ValueError(msg)
        if self.start and self.end and self.start >= self.end:
            msg = "'from' must be earlier than 'to'"
            raise ValueError(msg)
        self._check_metadata_filters()
        return self

    @property
    def uses_metadata_filter(self) -> bool:
        return self.username is not None or any(getattr(self, n) is not None for n in _WEB_ONLY)

    @property
    def implies_web(self) -> bool:
        return any(getattr(self, n) is not None for n in _WEB_ONLY)

    def _check_metadata_filters(self) -> None:
        if self.status_code is not None and self.status_class is not None:
            msg = "'status_code' and 'status_class' are mutually exclusive"
            raise ValueError(msg)
        if self.path is not None and self.path_prefix is not None:
            msg = "'path' and 'path_prefix' are mutually exclusive"
            raise ValueError(msg)
        if self.implies_web and self.category not in (None, Category.WEB):
            msg = "web filters (method, status, path, host) only apply to category 'web'"
            raise ValueError(msg)
        if self.path_prefix is not None:
            try:
                prefix_upper_bound(self.path_prefix)
            except ValueError:
                msg = "'path_prefix' is not a usable prefix"
                raise ValueError(msg) from None
        if not self.uses_metadata_filter:
            return
        if self.start is None:
            msg = "'from' is required when filtering on method, status, path, host or username"
            raise ValueError(msg)
        end = self.end or datetime.now(UTC)
        if end - self.start > MAX_METADATA_WINDOW:
            msg = "the time window for these filters must not exceed 7 days"
            raise ValueError(msg)


@router.get("", response_model=EventPage, summary="Search events (filters + cursor pagination)")
async def list_events(query: Annotated[EventQuery, Query()], service: Service) -> EventPage:
    flt = EventFilter(
        severities=tuple(query.severity),
        min_severity=query.min_severity,
        category=Category.WEB if query.implies_web else query.category,
        action=query.action,
        outcome=query.outcome,
        source_ip=query.source_ip,
        destination_ip=query.destination_ip,
        source_app=query.source_app,
        method=query.method,
        status_code=query.status_code,
        status_class=query.status_class,
        path=query.path,
        path_prefix=query.path_prefix,
        host=query.host,
        username=query.username,
        start=query.start,
        end=query.end,
    )
    return await service.search(
        flt, limit=query.limit, cursor=query.cursor, ascending=query.sort == "timestamp"
    )


@router.get("/{event_id}", response_model=EventDetail, summary="Get one event, including raw")
async def get_event(event_id: str, service: Service) -> EventDetail:
    return await service.get_event(event_id)
