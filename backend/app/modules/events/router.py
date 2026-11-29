"""Event retrieval for human users (viewer and above)."""

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.common.pagination import DEFAULT_LIMIT, MAX_LIMIT
from app.modules.auth.deps import require_role
from app.modules.events.deps import get_events_service
from app.modules.events.repository import EventFilter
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
        return self


@router.get("", response_model=EventPage, summary="Search events (filters + cursor pagination)")
async def list_events(query: Annotated[EventQuery, Query()], service: Service) -> EventPage:
    flt = EventFilter(
        severities=tuple(query.severity),
        min_severity=query.min_severity,
        category=query.category,
        action=query.action,
        outcome=query.outcome,
        source_ip=query.source_ip,
        destination_ip=query.destination_ip,
        source_app=query.source_app,
        start=query.start,
        end=query.end,
    )
    return await service.search(
        flt, limit=query.limit, cursor=query.cursor, ascending=query.sort == "timestamp"
    )


@router.get("/{event_id}", response_model=EventDetail, summary="Get one event, including raw")
async def get_event(event_id: str, service: Service) -> EventDetail:
    return await service.get_event(event_id)
