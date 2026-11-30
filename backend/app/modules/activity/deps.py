from typing import Annotated

from fastapi import Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.deps import get_database
from app.modules.activity.repository import ActivityRepository
from app.modules.activity.service import ActivityService


def get_activity_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> ActivityService:
    return ActivityService(ActivityRepository(database))
