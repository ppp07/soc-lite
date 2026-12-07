"""Audit trail writer. Records never contain passwords, tokens, API keys or hashes."""

from datetime import datetime
from typing import Any

import structlog
from bson import ObjectId
from pymongo.errors import PyMongoError

from app.common.pagination import decode_cursor, encode_cursor
from app.db.client import Document
from app.modules.audit.repository import AuditFilter, AuditRepository
from app.modules.audit.schemas import (
    AuditAction,
    AuditOutcome,
    AuditPage,
    AuditQuery,
    AuditRecordOut,
)

_FORBIDDEN_FRAGMENTS = ("password", "secret", "token", "key", "hash", "authorization")
_logger = structlog.get_logger(__name__)


def _sanitize_value(value: Any, depth: int) -> Any:
    if isinstance(value, str):
        return value[:200]
    if depth >= _WRITE_MAX_DEPTH:
        return value if value is None or isinstance(value, bool | int | float) else "[truncated]"
    if isinstance(value, dict):
        return sanitize_details(value, _depth=depth + 1)
    if isinstance(value, list | tuple):
        return [_sanitize_value(item, depth + 1) for item in value]
    return value


_WRITE_MAX_DEPTH = 6


def sanitize_details(details: dict[str, Any], _depth: int = 0) -> Document:
    """Drop sensitive-looking keys at every nesting level and truncate strings.

    Audit details are never trusted: a nested ``{"request": {"token": ...}}`` is cleaned on
    write, not only when it is read back (``redact_for_read`` stays as a second layer).
    """
    clean: Document = {}
    for key, value in details.items():
        if any(fragment in str(key).lower() for fragment in _FORBIDDEN_FRAGMENTS):
            continue
        clean[key] = _sanitize_value(value, _depth)
    return clean


_READ_MAX_DEPTH = 3
_READ_MAX_ITEMS = 50
_READ_MAX_STRING = 200


def _redact(value: Any, depth: int, budget: list[int]) -> Any:
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, str):
        return value[:_READ_MAX_STRING]
    if depth >= _READ_MAX_DEPTH:
        return "[truncated]"
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            key = str(key)
            if any(fragment in key.lower() for fragment in _FORBIDDEN_FRAGMENTS):
                continue
            if budget[0] <= 0:
                break
            budget[0] -= 1
            clean[key[:64]] = _redact(item, depth + 1, budget)
        return clean
    if isinstance(value, list | tuple):
        out: list[Any] = []
        for item in value:
            if budget[0] <= 0:
                break
            budget[0] -= 1
            out.append(_redact(item, depth + 1, budget))
        return out
    return str(value)[:_READ_MAX_STRING]


def redact_for_read(details: Any) -> dict[str, Any]:
    """Sanitize stored details again at read time, at every nesting level.

    Defence in depth for records written before the writer's rules were tightened, or by a
    future code path that forgets to sanitize: sensitive-looking keys are dropped wherever they
    appear, strings and nesting are bounded, and non-JSON values are stringified.
    """
    if not isinstance(details, dict):
        return {}
    result = _redact(details, 0, [_READ_MAX_ITEMS])
    return result if isinstance(result, dict) else {}


def _out(doc: Document) -> AuditRecordOut:
    def text(name: str) -> str | None:
        value = doc.get(name)
        return value if isinstance(value, str) else None

    ts = doc.get("ts")
    assert isinstance(ts, datetime)  # noqa: S101 - written by AuditRepository.insert
    return AuditRecordOut(
        id=str(doc["_id"]),
        ts=ts,
        actor_id=text("actor_id") or "system",
        actor_role=text("actor_role"),
        action=text("action") or "",
        outcome=text("outcome") or "",
        target_type=text("target_type"),
        target_id=text("target_id"),
        ip=text("ip"),
        request_id=text("request_id"),
        details=redact_for_read(doc.get("details")),
    )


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

    async def search(self, query: AuditQuery) -> AuditPage:
        ascending = query.sort == "ts"
        after = decode_cursor(query.cursor, ascending=ascending) if query.cursor else None
        flt = AuditFilter(
            actor_id=query.actor_id,
            action=query.action,
            outcome=query.outcome.value if query.outcome else None,
            target_type=query.target_type,
            target_id=query.target_id,
            ip=query.ip,
            request_id=query.request_id,
            start=query.start,
            end=query.end,
        )
        docs = await self._repository.find_page(
            flt, limit=query.limit + 1, ascending=ascending, after=after
        )
        page, has_more = docs[: query.limit], len(docs) > query.limit
        next_cursor = None
        if has_more and page:
            last = page[-1]
            oid, ts = last["_id"], last["ts"]
            assert isinstance(oid, ObjectId)  # noqa: S101
            assert isinstance(ts, datetime)  # noqa: S101
            next_cursor = encode_cursor(ts, oid, ascending=ascending)
        return AuditPage(items=[_out(d) for d in page], next_cursor=next_cursor)

    async def record_read(
        self,
        query: AuditQuery,
        *,
        returned: int,
        actor_id: str,
        actor_role: str,
        ip: str | None,
        request_id: str | None,
    ) -> None:
        """Record that an admin started an audit query (ADR-0016 section 3).

        Called after the read completed, once per query (never for a follow-up page), so the
        read cannot return its own record: one read causes at most one write and a write causes
        no read. ``details`` holds the validated filter values and a row count, never rows.
        """
        await self.record(
            AuditAction.AUDIT_READ,
            AuditOutcome.SUCCESS,
            actor_id=actor_id,
            actor_role=actor_role,
            target_type="audit_log",
            ip=ip,
            request_id=request_id,
            details={"filters": query.used_filters(), "returned": returned},
        )
