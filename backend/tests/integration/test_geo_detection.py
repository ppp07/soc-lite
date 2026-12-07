"""Geo rules end to end against a real MongoDB: enabling, GeoIP availability, evidence,
deduplication and privacy of what gets stored. Synthetic events and a synthetic database."""

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.db.client import Document, create_client
from app.db.indexes import ALERTS, EVENTS, ensure_indexes
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository, RuleConfigRepository
from app.modules.detection.schemas import RuleUpdate
from app.modules.detection.service import DetectionService, RulesService
from app.modules.events.repository import EventsRepository
from app.modules.geoip import GeoResolver, MmdbResolver, NullResolver
from app.modules.users.schemas import Role, UserRecord
from tests.geo_fixture import LONDON_IP, NYC_IP, build_test_db

pytestmark = [pytest.mark.mongo, pytest.mark.anyio]

NOW = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
ADMIN = UserRecord(
    id="507f1f77bcf86cd799439011",
    email="admin@example.com",
    username="admin",
    password_hash="x",
    role=Role.ADMIN,
    is_active=True,
    created_at=NOW,
)
GEO_KEYS = ("auth.new_country_login", "auth.impossible_travel")


def make_event(
    seconds_ago: float, ip: str, outcome: str = "success", user: str = "alice"
) -> Document:
    return {
        "timestamp": NOW - timedelta(seconds=seconds_ago),
        "ingested_at": datetime.now(UTC),
        "category": "authentication",
        "action": "ssh_login",
        "outcome": outcome,
        "severity": "low",
        "severity_rank": 1,
        "description": "simulated",
        "source_ip": ip,
        "destination_ip": None,
        "source_app": "sshd",
        "metadata": {"username": user},
        "raw": "sensitive raw line",
    }


class Stack:
    def __init__(self, database: AsyncDatabase[Document], settings: Settings) -> None:
        self.database = database
        self.settings = settings
        self.rules = RulesService(
            RuleConfigRepository(database), AuditService(AuditRepository(database))
        )

    def detection(self, geo: GeoResolver | None) -> DetectionService:
        return DetectionService(
            self.settings,
            EventsRepository(self.database),
            AlertsRepository(self.database),
            self.rules,
            geo,
        )

    async def enable_geo_rules(self) -> None:
        for key in GEO_KEYS:
            await self.rules.update_rule(
                key, RuleUpdate(enabled=True), actor=ADMIN, ip=None, request_id=None
            )

    async def alerts(self, rule_key: str) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = (
            await self.database[ALERTS].find({"rule_key": rule_key}).to_list(None)
        )
        return found


@pytest.fixture
async def stack(db_settings: Settings) -> AsyncIterator[Stack]:
    client = create_client(db_settings)
    try:
        database = client[db_settings.mongodb_db]
        await ensure_indexes(database, db_settings)
        yield Stack(database, db_settings)
    finally:
        await client.close()


@pytest.fixture(scope="module")
def resolver(tmp_path_factory: pytest.TempPathFactory) -> MmdbResolver:
    return MmdbResolver(build_test_db(tmp_path_factory.mktemp("geo") / "t.mmdb"))


async def seed_travel(stack: Stack) -> None:
    await stack.database[EVENTS].insert_many(
        [make_event(3600 + 30, LONDON_IP), make_event(30, NYC_IP)]
    )


async def test_geo_rules_are_off_until_enabled(stack: Stack, resolver: MmdbResolver) -> None:
    await seed_travel(stack)
    summary = await stack.detection(resolver).run(NOW)
    assert summary.rules_skipped == []
    for key in GEO_KEYS:  # the IP-based rules may fire on this data; the geo rules must not
        assert await stack.alerts(key) == []


async def test_impossible_travel_alert_is_explainable_and_stamped_with_db_build(
    stack: Stack, resolver: MmdbResolver
) -> None:
    await stack.enable_geo_rules()
    await seed_travel(stack)
    summary = await stack.detection(resolver).run(NOW)
    assert summary.rules_skipped == []
    [alert] = await stack.alerts("auth.impossible_travel")
    assert alert["severity"] == "medium"
    assert alert["entity_key"].startswith("user:alice|travel:")
    assert alert["details"]["from_country"] == "GB"
    assert alert["details"]["to_country"] == "US"
    assert alert["details"]["geoip_db_build"] == resolver.build_date
    assert len(alert["evidence_event_ids"]) == 2
    assert alert["mitre"][0]["technique_id"] == "T1078"
    assert "implied speed" in alert["severity_reason"]
    # No location is written back onto events: enrichment is in-memory only.
    stored = await stack.database[EVENTS].find_one({"source_ip": NYC_IP})
    assert stored is not None
    assert "geo" not in stored
    metadata = cast(dict[str, Any], stored["metadata"])
    assert "geo" not in metadata


async def test_rerun_deduplicates_the_geo_alert(stack: Stack, resolver: MmdbResolver) -> None:
    await stack.enable_geo_rules()
    await seed_travel(stack)
    service = stack.detection(resolver)
    await service.run(NOW)
    second = await service.run(NOW + timedelta(minutes=1))
    assert second.alerts_created == 0
    assert len(await stack.alerts("auth.impossible_travel")) == 1


async def test_new_country_alert_from_an_established_account(
    stack: Stack, resolver: MmdbResolver
) -> None:
    await stack.enable_geo_rules()
    history = [make_event(86_400 * (i + 1), LONDON_IP) for i in range(6)]
    await stack.database[EVENTS].insert_many([*history, make_event(120, NYC_IP)])
    summary = await stack.detection(resolver).run(NOW)
    assert summary.rules_skipped == []
    [alert] = await stack.alerts("auth.new_country_login")
    assert alert["severity"] == "low"
    assert alert["details"]["country"] == "US"
    assert alert["details"]["known_countries"] == "GB"


@pytest.mark.parametrize("geo", [None, NullResolver()])
async def test_enabled_geo_rules_report_skipped_without_a_database(
    stack: Stack, geo: GeoResolver | None
) -> None:
    await stack.enable_geo_rules()
    await seed_travel(stack)
    summary = await stack.detection(geo).run(NOW)
    assert {(s.rule_key, s.reason) for s in summary.rules_skipped} == {
        (k, "geoip_unavailable") for k in GEO_KEYS
    }
    assert summary.alerts_created == 0
    for key in GEO_KEYS:
        assert await stack.alerts(key) == []


async def test_other_rules_still_run_when_geoip_is_unavailable(stack: Stack) -> None:
    await stack.enable_geo_rules()
    docs: list[Document] = [make_event(10 + i, "203.0.113.9", "failure", "root") for i in range(25)]
    await stack.database[EVENTS].insert_many(docs)
    summary = await stack.detection(None).run(NOW)
    assert summary.alerts_created >= 1
    assert len(summary.rules_skipped) == 2


async def test_private_and_unlocatable_sources_raise_nothing(
    stack: Stack, resolver: MmdbResolver
) -> None:
    await stack.enable_geo_rules()
    docs: list[Any] = [make_event(86_400 * (i + 1), "10.0.0.5") for i in range(6)]
    docs += [make_event(3600, "10.0.0.6"), make_event(60, "1.1.1.1")]
    await stack.database[EVENTS].insert_many(docs)
    summary = await stack.detection(resolver).run(NOW)
    assert summary.rules_skipped == []
    for key in GEO_KEYS:  # the IP-based rules may fire on this data; the geo rules must not
        assert await stack.alerts(key) == []
