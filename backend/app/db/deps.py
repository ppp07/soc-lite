"""FastAPI dependency exposing the application database."""

from fastapi import Request
from pymongo.asynchronous.database import AsyncDatabase

from app.core.errors import ServiceUnavailableError
from app.db.client import Document


def get_database(request: Request) -> AsyncDatabase[Document]:
    database: AsyncDatabase[Document] | None = getattr(request.app.state, "db", None)
    if database is None:
        raise ServiceUnavailableError("The database is not configured.")
    return database
