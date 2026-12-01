"""Dashboard aggregates are computed from real stored documents (real MongoDB, no mocks)."""

from datetime import UTC, datetime, timedelta
from itertools import pairwise
from typing import Any

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from tests.integration.conftest import Team
from tests.integration.helpers import API

pytestmark = pytest.mark.mongo

RANKS = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Data:
    def __init__(self, uri: str, db: str) -> None:
        self._uri, self._db = uri, db

    def _insert(self, collection: str, docs: list[dict[str, Any]]) -> None:
        with MongoClient[dict[str, Any]](self._uri) as client:
            client[self._db][collection].insert_many(docs)

    def events(self, specs: list[tuple[datetime, dict[str, Any]]]) -> None:
        self._insert(
            "events",
            [{"timestamp": ts, "source_ip": "10.0.0.1", **extra} for ts, extra in specs],
        )

    def alerts(self, specs: list[tuple[datetime, str, str]]) -> None:
        self._insert(
            "alerts",
            [
                {
                    "fingerprint": f"fp-{i}",
                    "created_at": ts,
                    "severity": sev,
                    "severity_rank": RANKS[sev],
                    "status": status,
                }
                for i, (ts, sev, status) in enumerate(specs)
            ],
        )

    def incidents(self, specs: list[tuple[str, datetime, datetime | None]]) -> None:
        self._insert(
            "incidents",
            [
                {
                    "reference": f"INC-{i}",
                    "status": status,
                    "created_at": created,
                    "resolved_at": res,
                }
                for i, (status, created, res) in enumerate(specs)
            ],
        )


@pytest.fixture
def data(mongo_uri: str, db_name: str, team: Team) -> Data:
    _ = team  # app started and users exist
    return Data(mongo_uri, db_name)


def get(client: TestClient, team: Team, path: str, role: str = "viewer") -> Any:
    return client.get(f"{API}/dashboard{path}", headers=team.tokens[role])


NOW = datetime.now(UTC)
HOUR = NOW.replace(minute=0, second=0, microsecond=0)


def test_requires_authentication(db_client: TestClient) -> None:
    for path in ("/summary", "/timeseries?metric=events", "/top?field=user"):
        assert db_client.get(f"{API}/dashboard{path}").status_code == 401


def test_empty_database_reports_zero_and_mttr_unavailable(
    db_client: TestClient, team: Team
) -> None:
    body = get(db_client, team, "/summary").json()
    assert body["events_per_minute"]["value"] == 0
    assert body["open_alerts"] == {"value": 0, "previous": None}
    assert body["mttr_minutes"]["available"] is False
    assert body["mttr_minutes"]["value"] is None
    assert body["mttr_minutes"]["reason"]
    assert set(body["window"]) == {"from", "to"}


def test_summary_counts(db_client: TestClient, team: Team, data: Data) -> None:
    def ago(**kw: float) -> datetime:
        return NOW - timedelta(**kw)

    data.events(
        [(ago(hours=1), dict[str, Any]())] * 1440
        + [(ago(hours=30), {})] * 720  # prior window
        + [(ago(hours=60), {})]  # outside both
    )
    data.alerts(
        [
            (ago(hours=2), "critical", "new"),
            (ago(hours=3), "critical", "resolved"),
            (ago(hours=3), "high", "in_progress"),
            (ago(hours=4), "low", "false_positive"),
            (ago(hours=30), "critical", "new"),  # prior window
            (ago(hours=80), "critical", "new"),  # outside both, but still open
        ]
    )
    data.incidents(
        [
            ("open", ago(hours=5), None),
            ("contained", ago(hours=5), None),
            ("resolved", ago(hours=10), ago(hours=8)),  # 120 min
            ("closed", ago(hours=12), ago(hours=11)),  # 60 min
            ("resolved", ago(hours=40), ago(hours=30)),  # prior window, 600 min
        ]
    )
    body = get(db_client, team, "/summary").json()
    assert body["events_per_minute"] == {"value": 1.0, "previous": 0.5}
    assert body["events_total"] == {"value": 1440, "previous": 720}
    assert body["open_alerts"] == {"value": 4, "previous": None}  # new, in_progress, new, new
    assert body["critical_alerts"] == {"value": 2, "previous": 1}
    assert body["alerts_by_severity"] == {
        "critical": 2, "high": 1, "medium": 0, "low": 1, "info": 0
    }  # fmt: skip
    assert body["open_incidents"] == {"value": 2, "previous": None}
    mttr = body["mttr_minutes"]
    assert mttr == {
        "available": True,
        "value": 90.0,
        "previous": 600.0,
        "sample_size": 2,
        "reason": None,
    }


def test_events_series_is_24_zero_filled_hours(
    db_client: TestClient, team: Team, data: Data
) -> None:
    data.events(
        [
            (HOUR + timedelta(seconds=1), {}),
            (HOUR + timedelta(seconds=2), {}),
            (HOUR - timedelta(hours=3) + timedelta(minutes=30), {}),
            (HOUR - timedelta(hours=40), {}),  # outside the window
        ]
    )
    body = get(db_client, team, "/timeseries?metric=events").json()
    assert body["metric"] == "events"
    assert body["interval"] == "hour"
    points = body["points"]
    assert len(points) == 24
    stamps = [datetime.fromisoformat(p["ts"]) for p in points]
    assert stamps == sorted(stamps)
    assert stamps[-1] == HOUR
    assert all(b - a == timedelta(hours=1) for a, b in pairwise(stamps))
    values = {s: p["value"] for s, p in zip(stamps, points, strict=True)}
    assert values[HOUR] == 2
    assert values[HOUR - timedelta(hours=3)] == 1
    assert sum(values.values()) == 3


def test_alerts_series_stacks_by_severity(db_client: TestClient, team: Team, data: Data) -> None:
    data.alerts(
        [
            (HOUR + timedelta(seconds=1), "critical", "new"),
            (HOUR + timedelta(seconds=2), "critical", "new"),
            (HOUR + timedelta(seconds=3), "medium", "new"),
            (HOUR - timedelta(hours=1), "info", "new"),
        ]
    )
    points = get(db_client, team, "/timeseries?metric=alerts").json()["points"]
    assert len(points) == 24
    last = points[-1]
    assert (last["critical"], last["medium"], last["high"], last["low"]) == (2, 1, 0, 0)
    assert points[-2]["info"] == 1


def test_top_lists(db_client: TestClient, team: Team, data: Data) -> None:
    recent = NOW - timedelta(hours=1)
    data.events(
        [(recent, {"source_ip": "1.1.1.1", "metadata": {"username": "root"}})] * 3
        + [(recent, {"source_ip": "2.2.2.2", "metadata": {"username": "admin"}})] * 2
        + [(recent, {"source_ip": "3.3.3.3"})]  # no username: never counted under a fake key
        + [(NOW - timedelta(hours=50), {"source_ip": "9.9.9.9"})] * 9  # outside the window
    )
    ips = get(db_client, team, "/top?field=source_ip&limit=2").json()
    assert ips == {
        "field": "source_ip",
        "items": [{"key": "1.1.1.1", "count": 3}, {"key": "2.2.2.2", "count": 2}],
    }
    users = get(db_client, team, "/top?field=user").json()["items"]
    assert users == [{"key": "root", "count": 3}, {"key": "admin", "count": 2}]


@pytest.mark.parametrize(
    "path",
    [
        "/timeseries",
        "/timeseries?metric=bogus",
        "/timeseries?metric=events&extra=1",
        "/top",
        "/top?field=password",
        "/top?field=user&limit=0",
        "/top?field=user&limit=21",
        "/top?field=metadata.username",
    ],
)
def test_rejects_invalid_parameters(db_client: TestClient, team: Team, path: str) -> None:
    assert get(db_client, team, path).status_code == 422


def test_every_role_with_viewer_access_can_read(db_client: TestClient, team: Team) -> None:
    for role in ("viewer", "analyst", "admin"):
        assert get(db_client, team, "/summary", role).status_code == 200
