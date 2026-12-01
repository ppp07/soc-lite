from typing import Annotated

from fastapi import Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.deps import get_database
from app.modules.dashboard.repository import DashboardRepository
from app.modules.dashboard.service import DashboardService


def get_dashboard_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> DashboardService:
    return DashboardService(DashboardRepository(database))
