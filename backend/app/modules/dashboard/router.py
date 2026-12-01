"""Read-only dashboard aggregates (viewer and above). The window is fixed at 24 hours."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field

from app.modules.auth.deps import require_role
from app.modules.dashboard.deps import get_dashboard_service
from app.modules.dashboard.schemas import (
    AlertsSeries,
    DashboardSummary,
    EventsSeries,
    SeriesMetric,
    TopField,
    TopList,
)
from app.modules.dashboard.service import DashboardService
from app.modules.users.schemas import Role

router = APIRouter(
    prefix="/dashboard", tags=["dashboard"], dependencies=[Depends(require_role(Role.VIEWER))]
)

Service = Annotated[DashboardService, Depends(get_dashboard_service)]


class SeriesQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    metric: SeriesMetric


class TopQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: TopField
    limit: int = Field(default=5, ge=1, le=20)


@router.get("/summary", response_model=DashboardSummary, response_model_by_alias=True)
async def summary(service: Service) -> DashboardSummary:
    return await service.summary()


@router.get("/timeseries", response_model=EventsSeries | AlertsSeries)
async def timeseries(
    query: Annotated[SeriesQuery, Query()], service: Service
) -> EventsSeries | AlertsSeries:
    if query.metric == "events":
        return await service.events_series()
    return await service.alerts_series()


@router.get("/top", response_model=TopList)
async def top(query: Annotated[TopQuery, Query()], service: Service) -> TopList:
    return await service.top(query.field, query.limit)
