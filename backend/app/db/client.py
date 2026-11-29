"""MongoDB client construction and health probing.

The connection string is a secret: it is never logged or included in error messages.
"""

from pymongo import AsyncMongoClient
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings

type Document = dict[str, object]


def create_client(settings: Settings) -> AsyncMongoClient[Document]:
    """Create (lazily connecting) async client from settings. Requires ``mongodb_uri``."""
    if settings.mongodb_uri is None:
        msg = "SOC_MONGODB_URI is not configured"
        raise RuntimeError(msg)
    password = settings.mongodb_password.get_secret_value() if settings.mongodb_password else None
    return AsyncMongoClient(
        settings.mongodb_uri.get_secret_value(),
        username=settings.mongodb_username,
        password=password,
        serverSelectionTimeoutMS=settings.mongodb_timeout_ms,
        connectTimeoutMS=settings.mongodb_timeout_ms,
        appname="soc-lite-backend",
        tz_aware=True,  # datetimes come back timezone-aware (UTC)
    )


async def ping(database: AsyncDatabase[Document]) -> bool:
    """Readiness probe: True when the server answers an authenticated command."""
    result = await database.command("ping")
    return bool(result.get("ok") == 1.0)
