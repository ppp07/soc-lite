from typing import Annotated

from fastapi import Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.deps import get_database
from app.modules.events.repository import EventsRepository
from app.modules.events.service import EventsService


def get_events_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> EventsService:
    return EventsService(EventsRepository(database))
