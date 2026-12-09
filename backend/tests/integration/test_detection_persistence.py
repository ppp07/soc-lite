"""Detection runs against a real MongoDB: alert creation, evidence links, deduplication."""

import asyncio
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from bson import ObjectId
from pydantic import ValidationError
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.core.errors import NotFoundError, ValidationFailedError
from app.db.client import Document, create_client
from app.db.indexes import ALERTS, EVENTS, ensure_indexes
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService
from app.modules.detection.repository import (
    AlertFilter,
    AlertsRepository,
    RuleConfigRepository,
)
from app.modules.detection.rules.auth_failures import RepeatedFailedLogin
from app.modules.detection.schemas import AlertStatus, RuleUpdate
from app.modules.detection.service import (
    AlertsService,
    DetectionService,
    RulesService,
)
from app.modules.events.repository import EventsRepository
from app.modules.events.service import EventsService
from app.modules.incidents.links import IncidentLinks
from app.modules.users.schemas import Role, UserRecord

pytestmark = [pytest.mark.mongo, pytest.mark.anyio]

NOW = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
ATTACKER = "203.0.113.9"


def admin_user() -> UserRecord:
    return UserRecord(
        id="507f1f77bcf86cd799439011",
        email="admin@example.com",
        username="admin",
        password_hash="x",
        role=Role.ADMIN,
        is_active=True,
        created_at=NOW,
    )


@dataclass
class Stack:
    database: AsyncDatabase[Document]
    detection: DetectionService
    rules: RulesService
    alerts: AlertsService
    alerts_repo: AlertsRepository


@pytest.fixture
async def stack(db_settings: Settings) -> AsyncIterator[Stack]:
    client = create_client(db_settings)
    try:
        database = client[db_settings.mongodb_db]
        await ensure_indexes(database, db_settings)
        events_repo = EventsRepository(database)
        alerts_repo = AlertsRepository(database)
        audit = AuditService(AuditRepository(database))
        rules = RulesService(RuleConfigRepository(database), audit)
        yield Stack(
            database=database,
            detection=DetectionService(db_settings, events_repo, alerts_repo, rules),
            rules=rules,
            alerts=AlertsService(alerts_repo, EventsService(events_repo), IncidentLinks(database)),
            alerts_repo=alerts_repo,
        )
    finally:
        await client.close()


def event_doc(
    seconds_ago: float, *, outcome: str = "failure", ip: str = ATTACKER, **kw: Any
) -> Document:
    return {
        "timestamp": NOW - timedelta(seconds=seconds_ago),
        "ingested_at": datetime.now(UTC),
        "category": kw.pop("category", "authentication"),
        "action": kw.pop("action", "ssh_login"),
        "outcome": outcome,
        "severity": "low",
        "severity_rank": 1,
        "description": "simulated",
        "source_ip": ip,
        "destination_ip": None,
        "source_app": "sshd",
        "metadata": kw.pop("metadata", {"username": "root"}),
        "raw": "sensitive raw line",
    }


async def add_events(stack: Stack, docs: list[Document]) -> list[ObjectId]:
    result = await stack.database[EVENTS].insert_many(docs)
    return list(result.inserted_ids)


async def count_alerts(stack: Stack, **query: Any) -> int:
    return await stack.database[ALERTS].count_documents(query)


async def burst(stack: Stack, n: int, *, ends_ago: float = 10, **kw: Any) -> list[ObjectId]:
    return await add_events(stack, [event_doc(ends_ago + i, **kw) for i in range(n)])


async def test_indexes_for_detection_exist(stack: Stack) -> None:
    alert_indexes = await stack.database[ALERTS].index_information()
    assert alert_indexes["fingerprint_unique"]["unique"] is True
    assert {"created_id", "status_sev_created", "rule_entity_seen", "technique"} <= set(
        alert_indexes
    )
    rules = await stack.database["detection_rules"].index_information()
    assert rules["key_unique"]["unique"] is True


async def test_run_with_no_events_creates_nothing(stack: Stack) -> None:
    summary = await stack.detection.run(NOW)
    assert summary.detections == 0
    assert summary.alerts_created == 0
    assert summary.rules_evaluated == 16
    assert await count_alerts(stack) == 0


async def test_brute_force_creates_linked_alert_with_mitre_snapshot(stack: Stack) -> None:
    ids = await burst(stack, 25)
    summary = await stack.detection.run(NOW)
    assert summary.events_evaluated >= 25
    assert summary.alerts_created == 2  # repeated_failed_login and brute_force both match
    page = await stack.alerts.search(
        AlertFilter(rule_key="auth.brute_force"), limit=10, cursor=None, ascending=False
    )
    [alert] = page.items
    assert alert.status is AlertStatus.NEW
    assert alert.severity.value == "high"
    assert "25 failed" in alert.severity_reason
    assert alert.count == 25
    assert alert.entities.ips == [ATTACKER]
    assert alert.entities.users == ["root"]
    assert {m.technique_id for m in alert.mitre} == {"T1110"}
    assert set(alert.evidence_event_ids) == {str(i) for i in ids}
    assert alert.first_seen < alert.last_seen
    detail = await stack.alerts.get_alert(alert.id)
    assert {e.id for e in detail.evidence} == {str(i) for i in ids}
    assert detail.rule_params["window_seconds"] == 300
    assert detail.window_seconds == 300


async def test_unmapped_rule_alert_states_why(stack: Stack) -> None:
    await burst(stack, 6)
    await stack.detection.run(NOW)
    page = await stack.alerts.search(
        AlertFilter(rule_key="auth.repeated_failed_login"), limit=10, cursor=None, ascending=False
    )
    [alert] = page.items
    assert alert.mitre == []
    assert alert.mitre_unmapped_reason


async def test_rerun_is_idempotent_no_duplicate_alerts(stack: Stack) -> None:
    await burst(stack, 25)
    first = await stack.detection.run(NOW)
    second = await stack.detection.run(NOW + timedelta(seconds=30))
    assert first.alerts_created == 2
    assert second.alerts_created == 0
    assert second.alerts_unchanged == 2
    assert await count_alerts(stack) == 2


async def test_concurrent_runs_never_duplicate(stack: Stack) -> None:
    await burst(stack, 25)
    await asyncio.gather(*(stack.detection.run(NOW) for _ in range(5)))
    assert await count_alerts(stack) == 2


async def test_continuing_attack_updates_same_alert(stack: Stack) -> None:
    first_ids = await burst(stack, 6, ends_ago=100)
    await stack.detection.run(NOW - timedelta(seconds=60))
    assert await count_alerts(stack) == 1
    # The attack continues; more failures arrive within the window.
    more_ids = await add_events(stack, [event_doc(40 - i) for i in range(8)])
    summary = await stack.detection.run(NOW)
    assert summary.alerts_created == 0
    assert summary.alerts_updated >= 1
    assert await count_alerts(stack) == 1
    [alert] = (
        await stack.alerts.search(AlertFilter(), limit=10, cursor=None, ascending=False)
    ).items
    assert alert.count == 14
    assert alert.severity.value == "medium"  # escalated 5 -> 10+ tier, never downgraded
    assert set(alert.evidence_event_ids) == {str(i) for i in [*first_ids, *more_ids]}


async def test_later_distinct_burst_is_a_new_alert(stack: Stack) -> None:
    await burst(stack, 6, ends_ago=5000)
    await stack.detection.run(NOW - timedelta(seconds=4000))
    await burst(stack, 6, ends_ago=10)
    await stack.detection.run(NOW)
    assert await count_alerts(stack, rule_key="auth.repeated_failed_login") == 2


async def test_different_entities_get_separate_alerts(stack: Stack) -> None:
    await burst(stack, 6)
    await burst(stack, 6, ip="198.51.100.77")
    await stack.detection.run(NOW)
    assert await count_alerts(stack, rule_key="auth.repeated_failed_login") == 2


async def test_closed_alert_is_not_reraised_or_modified(stack: Stack) -> None:
    await burst(stack, 6, ends_ago=100)
    await stack.detection.run(NOW - timedelta(seconds=60))
    await stack.database[ALERTS].update_many({}, {"$set": {"status": "false_positive"}})
    await add_events(stack, [event_doc(30 - i) for i in range(8)])
    summary = await stack.detection.run(NOW)
    assert summary.alerts_suppressed >= 1
    assert summary.alerts_created == 0
    [doc] = await stack.database[ALERTS].find({}).to_list()
    assert doc["status"] == "false_positive"
    assert doc["count"] == 6  # untouched


async def test_disabled_rule_does_not_alert(stack: Stack, db_settings: Settings) -> None:
    await burst(stack, 25)
    actor = admin_user()
    await stack.rules.update_rule(
        "auth.brute_force", RuleUpdate(enabled=False), actor=actor, ip=None, request_id=None
    )
    summary = await stack.detection.run(NOW)
    assert summary.rules_evaluated == 15
    assert await count_alerts(stack, rule_key="auth.brute_force") == 0
    assert await count_alerts(stack, rule_key="auth.repeated_failed_login") == 1


async def test_threshold_override_changes_detection(stack: Stack) -> None:
    await burst(stack, 3)
    assert (await stack.detection.run(NOW)).detections == 0
    actor = admin_user()
    await stack.rules.update_rule(
        "auth.repeated_failed_login",
        RuleUpdate(params={"severity": {"tiers": [{"min_count": 3, "severity": "medium"}]}}),
        actor=actor,
        ip=None,
        request_id=None,
    )
    summary = await stack.detection.run(NOW)
    assert summary.alerts_created == 1
    alert = await stack.database[ALERTS].find_one({})
    assert alert is not None
    assert alert["severity"] == "medium"
    params: Any = alert["rule_params"]
    assert params["severity"]["tiers"][0]["min_count"] == 3


async def test_malformed_event_documents_are_skipped_and_counted(stack: Stack) -> None:
    good = [event_doc(10 + i) for i in range(6)]
    bad: list[Document] = [
        {**event_doc(5), "source_ip": "garbage"},
        {**event_doc(5), "category": "nope"},
        {"timestamp": NOW - timedelta(seconds=5), "category": "authentication"},
    ]
    await add_events(stack, [*good, *bad])
    summary = await stack.detection.run(NOW)
    assert summary.events_skipped_malformed >= 3
    assert summary.alerts_created == 1


async def test_faulty_rule_does_not_stop_others(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_args: Any, **_kwargs: Any) -> None:
        msg = "simulated rule bug"
        raise RuntimeError(msg)

    await burst(stack, 25)
    monkeypatch.setattr(RepeatedFailedLogin, "evaluate", boom)
    summary = await stack.detection.run(NOW)
    assert summary.rule_errors == 1
    assert summary.rules_evaluated == 15
    assert await count_alerts(stack, rule_key="auth.brute_force") == 1


async def test_scan_cap_keeps_newest_and_reports_truncation(stack: Stack) -> None:
    capped = stack.detection
    capped._settings = capped._settings.model_copy(update={"detection_max_events_per_scan": 1000})
    # 1100 old harmless events, then a fresh burst that must still be seen.
    await add_events(
        stack,
        [event_doc(100 + i * 0.5, outcome="success", category="network") for i in range(1100)],
    )
    await burst(stack, 6)
    summary = await capped.run(NOW)
    assert summary.scans_truncated >= 1
    assert await count_alerts(stack, rule_key="auth.repeated_failed_login") == 1


async def test_scan_does_not_load_raw(stack: Stack) -> None:
    docs, truncated = await EventsRepository(stack.database).scan(
        start=NOW - timedelta(hours=1), end=NOW, categories=None, limit=10
    )
    assert docs == []
    assert truncated is False
    await burst(stack, 2)
    docs, _ = await EventsRepository(stack.database).scan(
        start=NOW - timedelta(hours=1), end=NOW, categories=None, limit=10
    )
    assert docs
    assert all("raw" not in d and "description" not in d for d in docs)


async def test_alert_filters_and_pagination(stack: Stack) -> None:
    await burst(stack, 25)
    await burst(stack, 6, ip="198.51.100.77")
    await stack.detection.run(NOW)
    everything = await stack.alerts.search(AlertFilter(), limit=2, cursor=None, ascending=False)
    assert len(everything.items) == 2
    assert everything.next_cursor is not None
    rest = await stack.alerts.search(
        AlertFilter(), limit=10, cursor=everything.next_cursor, ascending=False
    )
    assert len(rest.items) == 1
    ids = [a.id for a in [*everything.items, *rest.items]]
    assert len(set(ids)) == 3
    from app.modules.events.schemas import Severity

    high = await stack.alerts.search(
        AlertFilter(min_severity=Severity.HIGH), limit=10, cursor=None, ascending=False
    )
    assert [a.rule_key for a in high.items] == ["auth.brute_force"]
    by_ip = await stack.alerts.search(
        AlertFilter(ip="198.51.100.77"), limit=10, cursor=None, ascending=False
    )
    assert len(by_ip.items) == 1
    by_technique = await stack.alerts.search(
        AlertFilter(technique_id="T1110"), limit=10, cursor=None, ascending=False
    )
    assert [a.rule_key for a in by_technique.items] == ["auth.brute_force"]
    none = await stack.alerts.search(
        AlertFilter(statuses=(AlertStatus.RESOLVED,)), limit=10, cursor=None, ascending=False
    )
    assert none.items == []


async def test_alert_output_hides_internal_fields(stack: Stack) -> None:
    await burst(stack, 6)
    await stack.detection.run(NOW)
    [alert] = (
        await stack.alerts.search(AlertFilter(), limit=5, cursor=None, ascending=False)
    ).items
    dumped = alert.model_dump()
    assert not {"fingerprint", "severity_rank", "entity_key", "rule_params"} & set(dumped)


async def test_get_unknown_or_malformed_alert_id_is_not_found(stack: Stack) -> None:
    with pytest.raises(NotFoundError):
        await stack.alerts.get_alert("507f1f77bcf86cd799439011")
    with pytest.raises(NotFoundError):
        await stack.alerts.get_alert("{'$ne': 1}")


async def test_rule_update_validation_and_audit(stack: Stack) -> None:
    actor = admin_user()

    async def update(key: str, **body: Any) -> Any:
        return await stack.rules.update_rule(
            key, RuleUpdate(**body), actor=actor, ip="127.0.0.1", request_id="r1"
        )

    with pytest.raises(NotFoundError):
        await update("nope.rule", enabled=True)
    with pytest.raises(ValidationFailedError):
        await stack.rules.update_rule(
            "auth.brute_force", RuleUpdate(), actor=actor, ip=None, request_id=None
        )
    with pytest.raises(ValidationFailedError) as excinfo:
        await update("auth.brute_force", params={"window_seconds": 1})
    assert "window_seconds" in str(excinfo.value.detail)
    with pytest.raises(ValidationFailedError):
        await update("auth.brute_force", params={"unknown": 1})
    with pytest.raises(ValidationFailedError):
        await update("auth.brute_force", params={"severity": {"tiers": []}})
    with pytest.raises(ValidationError):
        RuleUpdate.model_validate({"enabled": True, "extra": 1})
    out = await update("auth.brute_force", enabled=False, params={"window_seconds": 120})
    assert out.enabled is False
    assert out.params["window_seconds"] == 120
    assert out.updated_by == actor.id
    actions: list[Any] = [
        d["action"]
        async for d in stack.database["audit_logs"].find({"target_id": "auth.brute_force"})
    ]
    assert sorted(actions) == ["rule.disable", "rule.params_update"]
    # Same values again: no change, no new audit records.
    await update("auth.brute_force", enabled=False, params={"window_seconds": 120})
    assert (
        await stack.database["audit_logs"].count_documents({"target_id": "auth.brute_force"}) == 2
    )


async def test_invalid_stored_params_fall_back_to_defaults(stack: Stack) -> None:
    await stack.database["detection_rules"].insert_one(
        {"key": "auth.brute_force", "enabled": True, "params": {"window_seconds": -5}}
    )
    rule = await stack.rules.get_rule("auth.brute_force")
    assert rule.params == rule.default_params


async def test_truncated_scan_skips_baseline_rule_instead_of_guessing(stack: Stack) -> None:
    capped = stack.detection
    capped._settings = capped._settings.model_copy(update={"detection_max_events_per_scan": 1000})
    # An established account with a long history from a familiar IP, plus a login from a new
    # IP. The history is bigger than the scan cap, so the baseline cannot be trusted.
    history = [
        event_doc(4000 + i * 10, outcome="success", ip="198.51.100.1", metadata={"username": "u"})
        for i in range(1100)
    ]
    new = event_doc(60, outcome="success", ip="192.0.2.50", metadata={"username": "u"})
    await add_events(stack, [*history, new])
    summary = await capped.run(NOW)
    assert summary.scans_truncated >= 1
    assert summary.rules_skipped_incomplete_history == 1
    assert await count_alerts(stack, rule_key="auth.unusual_source_ip") == 0


async def test_unusual_ip_still_detected_when_scan_is_complete(stack: Stack) -> None:
    history = [
        event_doc(4000 + i * 600, outcome="success", ip="198.51.100.1", metadata={"username": "u"})
        for i in range(8)
    ]
    new = event_doc(60, outcome="success", ip="192.0.2.50", metadata={"username": "u"})
    await add_events(stack, [*history, new])
    summary = await stack.detection.run(NOW)
    assert summary.rules_skipped_incomplete_history == 0
    assert await count_alerts(stack, rule_key="auth.unusual_source_ip") == 1


async def test_unknown_stored_status_does_not_abort_the_run(stack: Stack) -> None:
    await burst(stack, 6, ends_ago=100)
    await stack.detection.run(NOW - timedelta(seconds=60))
    await stack.database[ALERTS].update_many(
        {"rule_key": "auth.repeated_failed_login"}, {"$set": {"status": "escalated"}}
    )
    await burst(stack, 25, ends_ago=5, ip="198.51.100.200")  # unrelated brute force
    await add_events(stack, [event_doc(30 - i) for i in range(8)])  # extends the odd alert
    summary = await stack.detection.run(NOW)
    assert summary.detection_errors == 0
    assert summary.alerts_suppressed >= 1  # unknown status is treated as closed
    assert await count_alerts(stack, rule_key="auth.brute_force") == 1
    odd = await stack.database[ALERTS].find_one({"status": "escalated"})
    assert odd is not None
    assert odd["count"] == 6  # untouched


async def test_closed_alert_does_not_shadow_an_overlapping_open_one(stack: Stack) -> None:
    await burst(stack, 6, ends_ago=100)
    await stack.detection.run(NOW - timedelta(seconds=60))
    open_alert = await stack.database[ALERTS].find_one({"rule_key": "auth.repeated_failed_login"})
    assert open_alert is not None
    seen = cast("datetime", open_alert["last_seen"])
    closed = {k: v for k, v in open_alert.items() if k != "_id"}
    closed.update(
        status="resolved",
        fingerprint="resolved-copy",
        last_seen=seen + timedelta(seconds=30),  # later than the open one
    )
    await stack.database[ALERTS].insert_one(closed)
    await add_events(stack, [event_doc(30 - i) for i in range(8)])
    summary = await stack.detection.run(NOW)
    assert summary.alerts_updated >= 1
    refreshed = await stack.database[ALERTS].find_one({"_id": open_alert["_id"]})
    assert refreshed is not None
    assert refreshed["count"] == 14


async def test_severity_reason_tracks_count_growth(stack: Stack) -> None:
    await burst(stack, 12, ends_ago=100, ip="198.51.100.5")
    await stack.detection.run(NOW - timedelta(seconds=60))
    await add_events(stack, [event_doc(30 - i * 0.2, ip="198.51.100.5") for i in range(18)])
    await stack.detection.run(NOW)
    alert = await stack.database[ALERTS].find_one({"rule_key": "auth.repeated_failed_login"})
    assert alert is not None
    assert alert["count"] == 30
    assert alert["severity"] == "medium"
    reason: str = str(alert["severity_reason"])
    assert reason.startswith("30 failed")


# --- late-arriving events (Batch 2): ingested_at widens what is loaded, not how windows work ---


def late_doc(stamped_ago: float, *, ingested_ago: float = 30, **kw: Any) -> Document:
    doc = event_doc(stamped_ago, **kw)
    doc["ingested_at"] = NOW - timedelta(seconds=ingested_ago)
    return doc


async def late_burst(stack: Stack, n: int, *, stamped_ago: float = 3 * 3600, **kw: Any) -> None:
    await add_events(stack, [late_doc(stamped_ago + i, **kw) for i in range(n)])


async def test_late_burst_is_detected_but_not_when_feature_is_off(stack: Stack) -> None:
    await late_burst(stack, 6)  # stamped 3h ago, received 30s ago
    off = stack.detection
    off._settings = off._settings.model_copy(update={"detection_late_max_age_seconds": 0})
    summary = await off.run(NOW)
    assert summary.late_events_evaluated == 0  # old behaviour: invisible
    assert await count_alerts(stack, rule_key="auth.repeated_failed_login") == 0
    on = DetectionService(
        off._settings.model_copy(update={"detection_late_max_age_seconds": 86_400}),
        off._events,
        off._alerts,
        off._rules,
    )
    summary = await on.run(NOW)
    assert summary.late_events_evaluated == 6
    assert await count_alerts(stack, rule_key="auth.repeated_failed_login") == 1
    alert = await stack.database[ALERTS].find_one({"rule_key": "auth.repeated_failed_login"})
    assert alert is not None
    # Event-time semantics: the alert carries the event times, not the ingest time.
    first_seen = alert["first_seen"]
    assert isinstance(first_seen, datetime)
    assert first_seen.replace(tzinfo=UTC) < NOW - timedelta(hours=2, minutes=59)


async def test_late_detection_is_idempotent(stack: Stack) -> None:
    await late_burst(stack, 6)
    first = await stack.detection.run(NOW)
    second = await stack.detection.run(NOW + timedelta(minutes=15))
    assert first.alerts_created == 1
    assert second.alerts_created == 0
    assert await count_alerts(stack, rule_key="auth.repeated_failed_login") == 1


async def test_late_events_join_earlier_stored_neighbours(stack: Stack) -> None:
    # 3 events stored hours ago and 3 delivered late: only together do they reach the threshold.
    ago = 3 * 3600
    await add_events(stack, [late_doc(ago + i, ingested_ago=ago) for i in range(3)])
    await add_events(stack, [late_doc(ago + 10 + i, ingested_ago=20) for i in range(3)])
    await stack.detection.run(NOW)
    assert await count_alerts(stack, rule_key="auth.repeated_failed_login") == 1


async def test_old_events_that_were_not_just_ingested_are_not_reevaluated(stack: Stack) -> None:
    await late_burst(stack, 6, ingested_ago=5 * 3600)  # arrived long ago: not "late" any more
    summary = await stack.detection.run(NOW)
    assert summary.late_events_evaluated == 0
    assert await count_alerts(stack) == 0


async def test_events_older_than_max_age_are_ignored(stack: Stack) -> None:
    await late_burst(stack, 6, stamped_ago=2 * 86_400)
    summary = await stack.detection.run(NOW)
    assert summary.late_events_evaluated == 0
    assert await count_alerts(stack) == 0


async def test_late_scan_only_follows_entities_of_late_events(stack: Stack) -> None:
    other = "198.51.100.7"
    await add_events(
        stack,
        [
            late_doc(3 * 3600 + i, ingested_ago=3 * 3600, ip=other, metadata={"username": "alice"})
            for i in range(2)
        ],
    )
    await late_burst(stack, 6)
    summary = await stack.detection.run(NOW)
    assert summary.late_events_evaluated == 6  # the other host's old events are not dragged in


async def test_ingested_at_index_exists(stack: Stack) -> None:
    assert "ingested" in await stack.database[EVENTS].index_information()


# --- long-horizon rules (Batch 3): disabled by default, bounded scan, dedup across midnight ---

SLOW_KEYS = ("auth.slow_brute_force", "auth.password_spray", "auth.distributed_brute_force")


def auth_doc(at: datetime, *, ip: str, user: str | None, outcome: str = "failure") -> Document:
    doc = event_doc(0, outcome=outcome, ip=ip, metadata={"username": user} if user else {})
    doc["timestamp"] = at
    return doc


async def enable(stack: Stack, *keys: str) -> None:
    for key in keys:
        await stack.rules.update_rule(
            key,
            RuleUpdate(enabled=True),
            actor=admin_user(),
            ip=None,
            request_id=None,
        )


def slow_attack_docs(start: datetime, n: int, *, step_minutes: int = 10) -> list[Document]:
    return [
        auth_doc(start + timedelta(minutes=i * step_minutes), ip=ATTACKER, user="root")
        for i in range(n)
    ]


async def alert_keys(stack: Stack) -> list[str]:
    return sorted([str(a["rule_key"]) async for a in stack.database[ALERTS].find({})])


async def test_long_horizon_rules_are_disabled_until_enabled(stack: Stack) -> None:
    listed = {r.key: r for r in await stack.rules.list_rules()}
    assert all(listed[k].enabled is False for k in SLOW_KEYS)
    await add_events(stack, slow_attack_docs(NOW - timedelta(hours=8), 40))
    summary = await stack.detection.run(NOW)
    assert "auth.slow_brute_force" not in await alert_keys(stack)
    assert summary.rules_evaluated == 16
    assert summary.rules_skipped == []
    await enable(stack, "auth.slow_brute_force")
    assert (await stack.rules.get_rule("auth.slow_brute_force")).enabled is True
    summary = await stack.detection.run(NOW)
    assert summary.rules_evaluated == 17
    assert "auth.slow_brute_force" in await alert_keys(stack)


async def test_slow_alert_carries_mitre_evidence_and_explanation(stack: Stack) -> None:
    await enable(stack, "auth.slow_brute_force")
    await add_events(stack, slow_attack_docs(NOW - timedelta(hours=8), 40))
    await stack.detection.run(NOW)
    doc = await stack.database[ALERTS].find_one({"rule_key": "auth.slow_brute_force"})
    assert doc is not None
    assert doc["severity"] == "medium"
    mitre = doc["mitre"]
    assert isinstance(mitre, list)
    assert mitre[0]["technique_id"] == "T1110"
    assert isinstance(doc["evidence_event_ids"], list)
    assert len(doc["evidence_event_ids"]) == 40
    details = doc["details"]
    assert isinstance(details, dict)
    assert details["active_hours"] >= 6
    params = doc["rule_params"]
    assert isinstance(params, dict)
    assert params["horizon_seconds"] == 86_400
    assert "(>= 30)" in str(doc["severity_reason"])


async def test_spray_and_distributed_alerts_end_to_end(stack: Stack) -> None:
    await enable(stack, "auth.password_spray", "auth.distributed_brute_force")
    spray = [
        auth_doc(NOW - timedelta(hours=6, minutes=-i * 10), ip="203.0.113.50", user=f"acct{i % 12}")
        for i in range(24)
    ]
    dist = [
        auth_doc(
            NOW - timedelta(hours=5, minutes=-i * 7), ip=f"198.51.100.{i % 10 + 1}", user="victim"
        )
        for i in range(30)
    ]
    await add_events(stack, [*spray, *dist])
    await stack.detection.run(NOW)
    spray_alert = await stack.database[ALERTS].find_one({"rule_key": "auth.password_spray"})
    dist_alert = await stack.database[ALERTS].find_one({"rule_key": "auth.distributed_brute_force"})
    assert spray_alert is not None
    assert dist_alert is not None
    assert isinstance(spray_alert["mitre"], list)
    assert isinstance(dist_alert["mitre"], list)
    assert spray_alert["mitre"][0]["technique_id"] == "T1110.003"
    assert dist_alert["mitre"][0]["technique_id"] == "T1110"
    assert isinstance(spray_alert["entities"], dict)
    assert isinstance(dist_alert["entities"], dict)
    assert spray_alert["entities"]["ips"] == ["203.0.113.50"]
    assert dist_alert["entities"]["users"] == ["victim"]


async def test_long_horizon_run_is_idempotent_and_continuing_attack_merges(stack: Stack) -> None:
    await enable(stack, "auth.slow_brute_force")
    await add_events(stack, slow_attack_docs(NOW - timedelta(hours=9), 40))
    first = await stack.detection.run(NOW)
    again = await stack.detection.run(NOW)
    assert first.alerts_created == 1
    assert again.alerts_created == 0
    await add_events(stack, slow_attack_docs(NOW - timedelta(hours=2), 12))  # the attack continues
    later = await stack.detection.run(NOW + timedelta(minutes=30))
    assert later.alerts_created == 0
    assert await count_alerts(stack, rule_key="auth.slow_brute_force") == 1
    doc = await stack.database[ALERTS].find_one({"rule_key": "auth.slow_brute_force"})
    assert doc is not None
    assert isinstance(doc["count"], int)
    assert doc["count"] >= 50


async def test_attack_crossing_utc_midnight_is_one_alert(stack: Stack) -> None:
    await enable(stack, "auth.slow_brute_force")
    day = datetime(2026, 11, 28, 18, 0, tzinfo=UTC)  # 18:00 UTC, the day before NOW
    await add_events(stack, slow_attack_docs(day, 36))  # 18:00 .. 23:50 (before midnight)
    await stack.detection.run(datetime(2026, 11, 28, 23, 55, tzinfo=UTC))
    assert await count_alerts(stack, rule_key="auth.slow_brute_force") == 1
    midnight = datetime(2026, 11, 29, 0, 0, tzinfo=UTC)
    await add_events(stack, slow_attack_docs(midnight, 36))  # 00:00 .. 05:50 (after midnight)
    await stack.detection.run(datetime(2026, 11, 29, 6, 0, tzinfo=UTC))
    assert await count_alerts(stack, rule_key="auth.slow_brute_force") == 1  # merged, not doubled
    doc = await stack.database[ALERTS].find_one({"rule_key": "auth.slow_brute_force"})
    assert doc is not None
    assert isinstance(doc["count"], int)
    assert doc["count"] > 36


async def test_closed_long_horizon_alert_is_not_reraised(stack: Stack) -> None:
    await enable(stack, "auth.slow_brute_force")
    await add_events(stack, slow_attack_docs(NOW - timedelta(hours=9), 40))
    await stack.detection.run(NOW)
    await stack.database[ALERTS].update_many({}, {"$set": {"status": "false_positive"}})
    await add_events(stack, slow_attack_docs(NOW - timedelta(hours=1), 8))
    summary = await stack.detection.run(NOW + timedelta(minutes=5))
    assert summary.alerts_created == 0
    [doc] = await stack.database[ALERTS].find({"rule_key": "auth.slow_brute_force"}).to_list()
    assert doc["status"] == "false_positive"
    assert doc["count"] == 40


async def test_truncated_horizon_scan_skips_the_rules_and_says_so(stack: Stack) -> None:
    await enable(stack, *SLOW_KEYS)
    capped = stack.detection
    capped._settings = capped._settings.model_copy(update={"detection_slow_max_events": 50})
    await add_events(stack, slow_attack_docs(NOW - timedelta(hours=11), 60))  # more than the cap
    summary = await capped.run(NOW)
    assert summary.scans_truncated >= 1
    assert {s.rule_key for s in summary.rules_skipped} == set(SLOW_KEYS)
    assert all(s.reason == "scan_truncated" and s.event_limit == 50 for s in summary.rules_skipped)
    assert all(s.span_seconds == 86_400 + 900 for s in summary.rules_skipped)
    assert not set(SLOW_KEYS) & set(await alert_keys(stack))
    assert summary.rules_evaluated == 16  # the original, web and e-commerce rules still ran


async def test_entity_cap_overflow_is_reported_not_alerted(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.modules.detection.rules import slow_auth

    monkeypatch.setattr(slow_auth, "MAX_ENTITIES", 3)
    await enable(stack, "auth.slow_brute_force")
    await add_events(
        stack,
        [
            auth_doc(NOW - timedelta(hours=3, minutes=i), ip=f"198.51.100.{i + 1}", user="u")
            for i in range(10)
        ],
    )
    summary = await stack.detection.run(NOW)
    [skip] = summary.rules_skipped
    assert (skip.rule_key, skip.reason) == ("auth.slow_brute_force", "entity_cap_exceeded")
    assert await count_alerts(stack, rule_key="auth.slow_brute_force") == 0


async def test_original_rules_are_unaffected_by_enabling_the_new_ones(stack: Stack) -> None:
    await burst(stack, 25)
    await stack.detection.run(NOW)
    before = await alert_keys(stack)
    await stack.database[ALERTS].delete_many({})
    await enable(stack, *SLOW_KEYS)
    await stack.detection.run(NOW)
    after = [k for k in await alert_keys(stack) if k not in SLOW_KEYS]
    assert after == before
    assert before


async def test_late_arriving_slow_attack_events_inside_the_horizon_are_detected(
    stack: Stack,
) -> None:
    await enable(stack, "auth.slow_brute_force")
    docs = slow_attack_docs(NOW - timedelta(hours=8), 40)
    for d in docs:
        d["ingested_at"] = NOW - timedelta(seconds=20)  # a forwarder just delivered the backlog
    await add_events(stack, docs)
    await stack.detection.run(NOW)
    assert await count_alerts(stack, rule_key="auth.slow_brute_force") == 1


async def test_unpersistable_merge_is_reported_as_a_detection_error_not_a_success(
    stack: Stack, monkeypatch: pytest.MonkeyPatch
) -> None:
    await burst(stack, 6, ends_ago=100)
    await stack.detection.run(NOW - timedelta(seconds=60))
    await add_events(stack, [event_doc(40 - i) for i in range(8)])

    async def always_conflicts(*_args: object, **_kwargs: object) -> bool:
        return False  # another worker always wins the compare-and-set

    monkeypatch.setattr(AlertsRepository, "update_open", always_conflicts)
    summary = await stack.detection.run(NOW)

    assert summary.detection_errors == 1
    assert summary.alerts_updated == 0
    [alert] = (
        await stack.alerts.search(AlertFilter(), limit=10, cursor=None, ascending=False)
    ).items
    assert alert.count == 6  # the failed merge wrote nothing
