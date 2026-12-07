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
ALERTS = "alerts"
DETECTION_RULES = "detection_rules"
ACTIVITY = "activity"
INCIDENTS = "incidents"
INCIDENT_ALERTS = "incident_alerts"
CORRELATION_EXCLUSIONS = "correlation_exclusions"
PLAYBOOKS = "playbooks"
PLAYBOOK_EXECUTIONS = "playbook_executions"
COUNTERS = "counters"
REFRESH_TOKENS = "refresh_tokens"
SOURCES = "sources"
ML_MODELS = "ml_models"
ML_FEEDBACK = "ml_feedback"

_logger = structlog.get_logger(__name__)


def index_definitions(_settings: Settings) -> dict[str, list[IndexModel]]:
    events = [
        IndexModel([("timestamp", DESCENDING), ("_id", DESCENDING)], name="ts_id"),
        IndexModel([("severity_rank", DESCENDING), ("timestamp", DESCENDING)], name="sev_ts"),
        IndexModel([("category", ASCENDING), ("timestamp", DESCENDING)], name="cat_ts"),
        # Late-arrival detection: events received recently, whatever their event time.
        IndexModel([("ingested_at", DESCENDING)], name="ingested"),
        IndexModel([("source_ip", ASCENDING), ("timestamp", DESCENDING)], name="srcip_ts"),
        IndexModel([("source_app", ASCENDING), ("timestamp", DESCENDING)], name="app_ts"),
        # Idempotent re-delivery: one event per (credential, client-supplied fingerprint).
        IndexModel(
            [("source_key_id", ASCENDING), ("fingerprint", ASCENDING)],
            name="dedupe",
            unique=True,
            partialFilterExpression={"fingerprint": {"$type": "string"}},
        ),
        # Day 14 (ADR-0016): the operator Events filters. Each ends in (timestamp, _id) so the
        # keyset sort is served by the index. The web ones are partial on category=web, which the
        # API always adds when it filters on status or path, so the planner can always use them
        # and authentication events pay nothing. Measured on 300k events (docs/day14-...md).
        IndexModel(
            [("metadata.status_code", ASCENDING), ("timestamp", DESCENDING), ("_id", DESCENDING)],
            name="web_status_ts_id",
            partialFilterExpression={"category": "web"},
        ),
        IndexModel(
            [("metadata.path", ASCENDING), ("timestamp", DESCENDING), ("_id", DESCENDING)],
            name="web_path_ts_id",
            partialFilterExpression={"category": "web"},
        ),
        IndexModel(
            [("metadata.username", ASCENDING), ("timestamp", DESCENDING), ("_id", DESCENDING)],
            name="username_ts_id",
            partialFilterExpression={"metadata.username": {"$exists": True}},
        ),
    ]
    return {
        USERS: [
            IndexModel([("email", ASCENDING)], name="email_unique", unique=True),
            IndexModel([("username", ASCENDING)], name="username_unique", unique=True),
        ],
        REFRESH_TOKENS: [
            IndexModel([("token_hash", ASCENDING)], name="token_hash_unique", unique=True),
            IndexModel([("family_id", ASCENDING)], name="family"),
            IndexModel([("user_id", ASCENDING), ("revoked_at", ASCENDING)], name="user_revoked"),
            # Documents vanish a day after the absolute limit (nothing past it is usable).
            IndexModel([("purge_at", ASCENDING)], name="ttl_purge", expireAfterSeconds=0),
        ],
        API_KEYS: [
            IndexModel([("key_prefix", ASCENDING)], name="prefix_unique", unique=True),
            IndexModel(
                [("source_id", ASCENDING), ("created_at", DESCENDING)], name="source_created"
            ),
        ],
        SOURCES: [
            IndexModel([("name", ASCENDING)], name="name_unique", unique=True),
            IndexModel([("status", ASCENDING), ("last_seen_at", DESCENDING)], name="status_seen"),
        ],
        EVENTS: events,
        ALERTS: [
            # Deduplication: one alert per rule + entity + window bucket.
            IndexModel([("fingerprint", ASCENDING)], name="fingerprint_unique", unique=True),
            IndexModel([("created_at", DESCENDING), ("_id", DESCENDING)], name="created_id"),
            IndexModel(
                [("status", ASCENDING), ("severity_rank", DESCENDING), ("created_at", DESCENDING)],
                name="status_sev_created",
            ),
            IndexModel(
                [("rule_key", ASCENDING), ("entity_key", ASCENDING), ("last_seen", DESCENDING)],
                name="rule_entity_seen",
            ),
            IndexModel([("mitre.technique_id", ASCENDING)], name="technique"),
            # Correlation: open alerts seen recently.
            IndexModel([("status", ASCENDING), ("last_seen", DESCENDING)], name="status_last_seen"),
            IndexModel(
                [("entities.ips", ASCENDING), ("created_at", DESCENDING)], name="ip_created"
            ),
            IndexModel(
                [("assignee_id", ASCENDING), ("status", ASCENDING), ("created_at", DESCENDING)],
                name="assignee_status_created",
            ),
        ],
        ACTIVITY: [
            IndexModel(
                [("target_type", ASCENDING), ("target_id", ASCENDING), ("ts", DESCENDING)],
                name="target_ts",
            ),
        ],
        INCIDENTS: [
            IndexModel([("reference", ASCENDING)], name="reference_unique", unique=True),
            IndexModel([("created_at", DESCENDING), ("_id", DESCENDING)], name="created_id"),
            IndexModel(
                [("status", ASCENDING), ("severity_rank", DESCENDING), ("created_at", DESCENDING)],
                name="status_sev_created",
            ),
            IndexModel(
                [("assignee_id", ASCENDING), ("status", ASCENDING), ("created_at", DESCENDING)],
                name="assignee_status_created",
            ),
            # Correlation candidates: automatic incidents that saw an alert recently.
            IndexModel(
                [("origin", ASCENDING), ("last_alert_at", DESCENDING)], name="origin_last_alert"
            ),
        ],
        # Alerts an analyst removed from an automatic incident: never grouped automatically again.
        CORRELATION_EXCLUSIONS: [
            IndexModel([("alert_id", ASCENDING)], name="alert_unique", unique=True),
        ],
        INCIDENT_ALERTS: [
            # Duplicate prevention: an alert belongs to at most one incident (ADR-0010), which
            # also makes the (incident, alert) pair unique.
            IndexModel([("alert_id", ASCENDING)], name="alert_unique", unique=True),
            IndexModel([("incident_id", ASCENDING), ("linked_at", ASCENDING)], name="incident"),
        ],
        PLAYBOOKS: [
            IndexModel([("name_key", ASCENDING)], name="name_unique", unique=True),
            IndexModel([("enabled", ASCENDING), ("name_key", ASCENDING)], name="enabled_name"),
        ],
        PLAYBOOK_EXECUTIONS: [
            IndexModel([("reference", ASCENDING)], name="reference_unique", unique=True),
            # Duplicate prevention (ADR-0019): one active execution per incident and playbook,
            # enforced by the database. ``active`` is true until the execution is final.
            IndexModel(
                [("incident_id", ASCENDING), ("playbook_id", ASCENDING)],
                name="one_active_per_incident_playbook",
                unique=True,
                partialFilterExpression={"active": True},
            ),
            IndexModel(
                [("incident_id", ASCENDING), ("requested_at", DESCENDING), ("_id", DESCENDING)],
                name="incident_requested",
            ),
            IndexModel([("requested_at", DESCENDING), ("_id", DESCENDING)], name="requested_id"),
            IndexModel(
                [("status", ASCENDING), ("requested_at", DESCENDING)], name="status_requested"
            ),
            IndexModel([("playbook_id", ASCENDING), ("requested_at", DESCENDING)], name="playbook"),
        ],
        DETECTION_RULES: [IndexModel([("key", ASCENDING)], name="key_unique", unique=True)],
        ML_MODELS: [
            IndexModel([("version", ASCENDING)], name="version_unique", unique=True),
            # At most one active model, enforced by the database rather than by convention.
            IndexModel(
                [("status", ASCENDING)],
                name="one_active",
                unique=True,
                partialFilterExpression={"status": "active"},
            ),
        ],
        ML_FEEDBACK: [
            IndexModel(
                [("alert_id", ASCENDING), ("user_id", ASCENDING)],
                name="alert_user_unique",
                unique=True,
            ),
            IndexModel([("created_at", DESCENDING)], name="created"),
        ],
        AUDIT_LOGS: [
            IndexModel([("ts", DESCENDING)], name="ts"),
            IndexModel([("actor_id", ASCENDING), ("ts", DESCENDING)], name="actor_ts"),
            IndexModel([("action", ASCENDING), ("ts", DESCENDING)], name="action_ts"),
            # Keyset pagination over (ts, _id) (Day 14, ADR-0016): the sort of every audit query.
            # The three above do not end in _id, so a filtered page would sort in memory.
            IndexModel([("ts", DESCENDING), ("_id", DESCENDING)], name="ts_id"),
            IndexModel(
                [("actor_id", ASCENDING), ("ts", DESCENDING), ("_id", DESCENDING)],
                name="actor_ts_id",
            ),
            IndexModel(
                [("action", ASCENDING), ("ts", DESCENDING), ("_id", DESCENDING)],
                name="action_ts_id",
            ),
            # Lookups that otherwise scan the whole (unbounded, append-only) collection: follow
            # one request id, one target's history, one client address. Measured, Day 14.
            IndexModel(
                [("target_id", ASCENDING), ("ts", DESCENDING), ("_id", DESCENDING)],
                name="target_ts_id",
            ),
            IndexModel(
                [("ip", ASCENDING), ("ts", DESCENDING), ("_id", DESCENDING)], name="ip_ts_id"
            ),
            IndexModel([("request_id", ASCENDING)], name="request_id"),
        ],
    }


TTL_INDEX = "ttl_ingested_at"


async def _sync_ttl_index(database: AsyncDatabase[Document], settings: Settings) -> None:
    """Keep the events TTL index in line with SOC_EVENT_RETENTION_DAYS.

    ``create_indexes`` alone cannot change ``expireAfterSeconds`` (name/options conflict), and
    could never drop the index when retention is switched off.
    """
    collection = database[EVENTS]
    existing = await collection.index_information()
    wanted = settings.event_retention_days * 86400
    if wanted == 0:
        if TTL_INDEX in existing:
            await collection.drop_index(TTL_INDEX)
        return
    if TTL_INDEX not in existing:
        await collection.create_index(
            [("ingested_at", ASCENDING)], name=TTL_INDEX, expireAfterSeconds=wanted
        )
    elif existing[TTL_INDEX].get("expireAfterSeconds") != wanted:
        await database.command(
            "collMod",
            EVENTS,
            index={"name": TTL_INDEX, "expireAfterSeconds": wanted},
        )


async def ensure_indexes(database: AsyncDatabase[Document], settings: Settings) -> None:
    for collection, models in index_definitions(settings).items():
        await database[collection].create_indexes(models)
    await _sync_ttl_index(database, settings)
    _logger.info("db.indexes_ready")
