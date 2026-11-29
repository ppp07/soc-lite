"""Idempotent index bootstrap for every collection (run at startup).

Creating an index that already exists with identical options is a no-op, so this is safe on
every start. Changing an existing index's options requires a deliberate migration.
"""

import structlog
from pymongo import ASCENDING, DESCENDING, IndexModel
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.db.client import Document

USERS = "users"
API_KEYS = "api_keys"
EVENTS = "events"
AUDIT_LOGS = "audit_logs"

_logger = structlog.get_logger(__name__)


def index_definitions(settings: Settings) -> dict[str, list[IndexModel]]:
    events = [
        IndexModel([("timestamp", DESCENDING), ("_id", DESCENDING)], name="ts_id"),
        IndexModel([("severity_rank", DESCENDING), ("timestamp", DESCENDING)], name="sev_ts"),
        IndexModel([("category", ASCENDING), ("timestamp", DESCENDING)], name="cat_ts"),
        IndexModel([("source_ip", ASCENDING), ("timestamp", DESCENDING)], name="srcip_ts"),
        IndexModel([("source_app", ASCENDING), ("timestamp", DESCENDING)], name="app_ts"),
        # Idempotent re-delivery: one event per (credential, client-supplied fingerprint).
        IndexModel(
            [("source_key_id", ASCENDING), ("fingerprint", ASCENDING)],
            name="dedupe",
            unique=True,
            partialFilterExpression={"fingerprint": {"$type": "string"}},
        ),
    ]
    if settings.event_retention_days > 0:
        events.append(
            IndexModel(
                [("ingested_at", ASCENDING)],
                name="ttl_ingested_at",
                expireAfterSeconds=settings.event_retention_days * 86400,
            )
        )
    return {
        USERS: [
            IndexModel([("email", ASCENDING)], name="email_unique", unique=True),
            IndexModel([("username", ASCENDING)], name="username_unique", unique=True),
        ],
        API_KEYS: [IndexModel([("key_prefix", ASCENDING)], name="prefix_unique", unique=True)],
        EVENTS: events,
        AUDIT_LOGS: [
            IndexModel([("ts", DESCENDING)], name="ts"),
            IndexModel([("actor_id", ASCENDING), ("ts", DESCENDING)], name="actor_ts"),
            IndexModel([("action", ASCENDING), ("ts", DESCENDING)], name="action_ts"),
        ],
    }


async def ensure_indexes(database: AsyncDatabase[Document], settings: Settings) -> None:
    for collection, models in index_definitions(settings).items():
        await database[collection].create_indexes(models)
    _logger.info("db.indexes_ready")
