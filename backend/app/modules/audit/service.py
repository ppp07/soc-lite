"""Audit trail writer. Records never contain passwords, tokens, API keys or hashes."""

from typing import Any

import structlog
from pymongo.errors import PyMongoError

from app.db.client import Document
from app.modules.audit.repository import AuditRepository
from app.modules.audit.schemas import AuditAction, AuditOutcome

_FORBIDDEN_FRAGMENTS = ("password", "secret", "token", "key", "hash", "authorization")
_logger = structlog.get_logger(__name__)


def sanitize_details(details: dict[str, Any]) -> Document:
    """Drop sensitive-looking keys and truncate values; audit details are never trusted."""
    clean: Document = {}
    for key, value in details.items():
        if any(fragment in key.lower() for fragment in _FORBIDDEN_FRAGMENTS):
            continue
        clean[key] = value[:200] if isinstance(value, str) else value
    return clean


class AuditService:
    def __init__(self, repository: AuditRepository) -> None:
        self._repository = repository

    async def record(
        self,
        action: AuditAction,
        outcome: AuditOutcome,
        *,
        actor_id: str | None = None,
        actor_role: str | None = None,
        target_type: str | None = None,
        target_id: str | None = None,
        ip: str | None = None,
        request_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        """Best effort: an audit-store outage is logged loudly but never blocks the request."""
        record: Document = {
            "actor_id": actor_id or "system",
            "actor_role": actor_role,
            "action": action.value,
            "outcome": outcome.value,
            "target_type": target_type,
            "target_id": target_id,
            "ip": ip,
            "request_id": request_id,
            "details": sanitize_details(details or {}),
        }
        try:
            await self._repository.insert(record)
        except PyMongoError:
            _logger.error("audit.write_failed", action=action.value, exc_info=True)
