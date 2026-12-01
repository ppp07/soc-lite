"""Aggregation queries for the dashboard. Typed inputs only; every pipeline is bounded by a
time window or a status filter and returns small, grouped results."""

from datetime import UTC, datetime
from typing import Any

from pymongo.asynchronous.collection import AsyncCollection
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.indexes import ALERTS, EVENTS, INCIDENTS
from app.modules.dashboard.schemas import TopField
from app.modules.detection.schemas import OPEN_STATUSES
from app.modules.events.schemas import Severity

_OPEN_INCIDENT_STATUSES = ["open", "investigating", "contained"]
_RANK_TO_SEVERITY = {s.rank: s.value for s in Severity}
_TOP_PATHS: dict[TopField, str] = {"source_ip": "$source_ip", "user": "$metadata.username"}


def _aware(value: object) -> datetime:
    assert isinstance(value, datetime)  # noqa: S101
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def _run(
    collection: AsyncCollection[Document], pipeline: list[Document]
) -> list[dict[str, Any]]:
    cursor = await collection.aggregate(pipeline)
    return [d async for d in cursor]


class DashboardRepository:
    def __init__(self, database: AsyncDatabase[Document]) -> None:
        self._events = database[EVENTS]
        self._alerts = database[ALERTS]
        self._incidents = database[INCIDENTS]

    async def count_events(self, start: datetime, end: datetime) -> int:
        return await self._events.count_documents({"timestamp": {"$gte": start, "$lt": end}})

    async def alert_severity_counts(self, start: datetime, end: datetime) -> dict[str, int]:
        """Alerts created in ``[start, end)`` by severity name."""
        rows = await _run(
            self._alerts,
            [
                {"$match": {"created_at": {"$gte": start, "$lt": end}}},
                {"$group": {"_id": "$severity_rank", "n": {"$sum": 1}}},
            ],
        )
        return {
            _RANK_TO_SEVERITY[r["_id"]]: int(r["n"]) for r in rows if r["_id"] in _RANK_TO_SEVERITY
        }

    async def count_open_alerts(self) -> int:
        return await self._alerts.count_documents(
            {"status": {"$in": sorted(s.value for s in OPEN_STATUSES)}}
        )

    async def count_open_incidents(self) -> int:
        return await self._incidents.count_documents({"status": {"$in": _OPEN_INCIDENT_STATUSES}})

    async def resolution_durations(
        self, start: datetime, end: datetime
    ) -> tuple[float | None, int]:
        """(mean minutes created -> resolved, sample size) for incidents resolved in the window."""
        rows = await _run(
            self._incidents,
            [
                {"$match": {"resolved_at": {"$gte": start, "$lt": end}}},
                {
                    "$group": {
                        "_id": None,
                        "avg_ms": {"$avg": {"$subtract": ["$resolved_at", "$created_at"]}},
                        "n": {"$sum": 1},
                    }
                },
            ],
        )
        if not rows or not rows[0]["n"]:
            return None, 0
        return float(rows[0]["avg_ms"]) / 60_000.0, int(rows[0]["n"])

    async def events_by_hour(self, start: datetime, end: datetime) -> dict[datetime, int]:
        rows = await _run(
            self._events,
            [
                {"$match": {"timestamp": {"$gte": start, "$lt": end}}},
                {
                    "$group": {
                        "_id": {"$dateTrunc": {"date": "$timestamp", "unit": "hour"}},
                        "n": {"$sum": 1},
                    }
                },
            ],
        )
        return {_aware(r["_id"]): int(r["n"]) for r in rows}

    async def alerts_by_hour(
        self, start: datetime, end: datetime
    ) -> dict[datetime, dict[str, int]]:
        rows = await _run(
            self._alerts,
            [
                {"$match": {"created_at": {"$gte": start, "$lt": end}}},
                {
                    "$group": {
                        "_id": {
                            "h": {"$dateTrunc": {"date": "$created_at", "unit": "hour"}},
                            "r": "$severity_rank",
                        },
                        "n": {"$sum": 1},
                    }
                },
            ],
        )
        out: dict[datetime, dict[str, int]] = {}
        for r in rows:
            name = _RANK_TO_SEVERITY.get(r["_id"]["r"])
            if name is not None:
                out.setdefault(_aware(r["_id"]["h"]), {})[name] = int(r["n"])
        return out

    async def top(
        self, field: TopField, start: datetime, end: datetime, limit: int
    ) -> list[tuple[str, int]]:
        path = _TOP_PATHS[field]
        match: dict[str, Any] = {"timestamp": {"$gte": start, "$lt": end}}
        # Only real string values: events without the field are not counted under a fake key.
        match[path.removeprefix("$")] = {"$type": "string"}
        rows = await _run(
            self._events,
            [
                {"$match": match},
                {"$group": {"_id": path, "n": {"$sum": 1}}},
                {"$sort": {"n": -1, "_id": 1}},
                {"$limit": limit},
            ],
        )
        return [(str(r["_id"]), int(r["n"])) for r in rows]
