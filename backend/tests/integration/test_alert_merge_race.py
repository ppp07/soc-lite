"""Two workers merging into the same open alert from different (stale) reads.

``persist_detection`` reads an alert, computes the changes from that copy and writes them with a
compare-and-set on the alert's ``version``. Across processes the unique fingerprint stops
duplicate alerts; the version stops a worker that read an older copy from overwriting a newer
worker's merge. Every interleaving here is forced deterministically (a snapshot captured before
the competing write, or a competing write injected inside ``update_open``): no timing, no sleeps.

Rule-based and ML-generated alerts share ``persist_detection``, so the race tests run for both.
"""

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import cast

import pytest
from bson import ObjectId
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.db.client import Document, create_client
from app.db.indexes import ALERTS, ensure_indexes
from app.modules.detection.repository import AlertsRepository
from app.modules.detection.rules.base import Detection
from app.modules.detection.schemas import AlertStatus
from app.modules.detection.service import (
    MAX_MERGE_ATTEMPTS,
    AlertMergeConflict,
    persist_detection,
)
from app.modules.events.schemas import Severity
from app.modules.ml.service import ML_RULE_KEY

pytestmark = [pytest.mark.mongo, pytest.mark.anyio]

T0 = datetime(2026, 11, 29, 12, 0, 0, tzinfo=UTC)
NOW = T0 + timedelta(minutes=5)
WINDOW = timedelta(minutes=10)
E1, E2, E3 = (ObjectId() for _ in range(3))
KINDS = ["repeated_failed_login", ML_RULE_KEY]


def detection(
    kind: str,
    *,
    last_seen_s: int,
    count: int,
    evidence: tuple[ObjectId, ...],
    severity: Severity,
) -> Detection:
    return Detection(
        rule_key=kind,
        entity_key="ip:203.0.113.9",
        title="Repeated failed logins",
        description=f"{count} failures",
        severity=severity,
        severity_reason=f"{count} failures",
        first_seen=T0,
        last_seen=T0 + timedelta(seconds=last_seen_s),
        count=count,
        window=WINDOW,
        ips=("203.0.113.9",),
        users=(),
        evidence_event_ids=tuple(str(e) for e in evidence),
        details={"failures": count},
    )


def document(det: Detection, *, versioned: bool = True) -> Document:
    doc: Document = {
        "source": "ml" if det.rule_key == ML_RULE_KEY else "rule",
        "rule_key": det.rule_key,
        "entity_key": det.entity_key,
        "status": "new",
        "fingerprint": "fp-" + det.rule_key + det.entity_key,
        "severity": det.severity.value,
        "severity_rank": det.severity.rank,
        "severity_reason": det.severity_reason,
        "first_seen": det.first_seen,
        "last_seen": det.last_seen,
        "count": det.count,
        "title": det.title,
        "description": det.description,
        "details": dict(det.details),
        "entities": {"ips": list(det.ips), "users": []},
        "evidence_event_ids": [ObjectId(i) for i in det.evidence_event_ids],
        "created_at": T0,
        "updated_at": T0,
    }
    if det.rule_key == ML_RULE_KEY:
        doc["ml"] = {"score": 0.91, "model_version": "test"}
    if versioned:
        doc["version"] = 0
    return doc


@pytest.fixture
async def database(db_settings: Settings) -> AsyncIterator[AsyncDatabase[Document]]:
    client = create_client(db_settings)
    try:
        database = client[db_settings.mongodb_db]
        await ensure_indexes(database, db_settings)
        yield database
    finally:
        await client.close()


class StaleReader(AlertsRepository):
    """A worker whose first read of the alert is an older copy than what is now stored."""

    def __init__(self, database: AsyncDatabase[Document], snapshot: Document) -> None:
        super().__init__(database)
        self._snapshot = snapshot

    async def find_merge_target(self, *args: object, **kwargs: object) -> Document | None:
        return self._snapshot


class Contended(AlertsRepository):
    """Another worker merges into the alert inside every ``update_open`` of this one."""

    def __init__(self, database: AsyncDatabase[Document], *, times: int) -> None:
        super().__init__(database)
        self._database = database
        self._times = times
        self.update_attempts = 0

    async def update_open(
        self, alert_id: ObjectId, changes: Document, expected_version: int
    ) -> bool:
        self.update_attempts += 1
        if self._times > 0:
            self._times -= 1
            await AlertsRepository(self._database).update_open(
                alert_id, {"updated_at": datetime.now(UTC)}, expected_version
            )
        return await super().update_open(alert_id, changes, expected_version)


async def create(
    repo: AlertsRepository, kind: str, *, versioned: bool = True
) -> tuple[Detection, Document]:
    first = detection(kind, last_seen_s=10, count=3, evidence=(E1,), severity=Severity.LOW)
    outcome = await persist_detection(
        repo, first, lambda: document(first, versioned=versioned), now=NOW
    )
    assert outcome == "created"
    snapshot = await repo.get_by_fingerprint("fp-" + kind + first.entity_key)
    assert snapshot is not None
    return first, snapshot


async def stored(database: AsyncDatabase[Document], kind: str) -> Document:
    alert = await database[ALERTS].find_one({"rule_key": kind})
    assert alert is not None
    return alert


@pytest.mark.parametrize("kind", KINDS)
async def test_a_stale_worker_never_overwrites_a_newer_workers_merge(
    database: AsyncDatabase[Document], kind: str
) -> None:
    repo = AlertsRepository(database)
    _, snapshot = await create(repo, kind)
    newer = detection(kind, last_seen_s=300, count=8, evidence=(E1, E2), severity=Severity.HIGH)
    await persist_detection(repo, newer, lambda: document(newer), now=NOW)

    other = detection(kind, last_seen_s=60, count=5, evidence=(E1, E3), severity=Severity.MEDIUM)
    outcome = await persist_detection(
        StaleReader(database, snapshot), other, lambda: document(other), now=NOW
    )

    alert = await stored(database, kind)
    assert outcome == "updated"
    assert set(cast(list[ObjectId], alert["evidence_event_ids"])) == {
        E1,
        E2,
        E3,
    }  # nothing dropped, B's added
    assert alert["last_seen"] == T0 + timedelta(seconds=300)  # never moves backwards
    assert alert["count"] == 8
    assert alert["severity"] == "high"  # never downgraded
    assert alert["version"] == 2


async def test_legacy_alert_without_a_version_merges_and_becomes_versioned(
    database: AsyncDatabase[Document],
) -> None:
    repo = AlertsRepository(database)
    kind = "repeated_failed_login"
    _, snapshot = await create(repo, kind, versioned=False)
    assert "version" not in snapshot

    newer = detection(kind, last_seen_s=60, count=6, evidence=(E1, E2), severity=Severity.LOW)
    assert await persist_detection(repo, newer, lambda: document(newer), now=NOW) == "updated"
    assert (await stored(database, kind))["version"] == 1

    # A stale reader still holding the unversioned copy conflicts (it is not version 0 any more)
    # and merges on a retry instead of overwriting.
    other = detection(kind, last_seen_s=30, count=4, evidence=(E1, E3), severity=Severity.LOW)
    await persist_detection(
        StaleReader(database, snapshot), other, lambda: document(other), now=NOW
    )
    alert = await stored(database, kind)
    assert set(cast(list[ObjectId], alert["evidence_event_ids"])) == {E1, E2, E3}
    assert alert["count"] == 6
    assert alert["version"] == 2


async def test_alert_closed_while_a_stale_worker_holds_it_is_suppressed_not_modified(
    database: AsyncDatabase[Document],
) -> None:
    repo = AlertsRepository(database)
    kind = "repeated_failed_login"
    _, snapshot = await create(repo, kind)
    alert_id = snapshot["_id"]
    assert isinstance(alert_id, ObjectId)
    assert await repo.transition(
        alert_id,
        AlertStatus.NEW,
        {"status": AlertStatus.RESOLVED.value, "updated_at": NOW},
    )
    before = await stored(database, kind)

    later = detection(kind, last_seen_s=60, count=9, evidence=(E1, E2), severity=Severity.HIGH)
    outcome = await persist_detection(
        StaleReader(database, snapshot), later, lambda: document(later), now=NOW
    )

    assert outcome == "suppressed"
    assert await stored(database, kind) == before  # untouched, version included
    assert before["version"] == 1  # the transition bumped it


async def test_alert_closing_during_the_final_attempt_is_suppressed_not_a_conflict(
    database: AsyncDatabase[Document],
) -> None:
    repo = AlertsRepository(database)
    kind = "repeated_failed_login"
    _, snapshot = await create(repo, kind)
    alert_id = snapshot["_id"]
    assert isinstance(alert_id, ObjectId)

    class ClosesThenConflicts(AlertsRepository):
        async def update_open(
            self, alert_id: ObjectId, changes: Document, expected_version: int
        ) -> bool:
            await self.transition(
                alert_id, AlertStatus.NEW, {"status": "resolved", "updated_at": NOW}
            )
            return await super().update_open(alert_id, changes, expected_version)

    later = detection(kind, last_seen_s=60, count=9, evidence=(E1, E2), severity=Severity.HIGH)
    outcome = await persist_detection(
        ClosesThenConflicts(database), later, lambda: document(later), now=NOW
    )
    assert outcome == "suppressed"
    assert (await stored(database, kind))["count"] == 3


async def test_one_conflict_is_retried_and_succeeds(database: AsyncDatabase[Document]) -> None:
    kind = "repeated_failed_login"
    await create(AlertsRepository(database), kind)
    repo = Contended(database, times=1)
    later = detection(kind, last_seen_s=60, count=9, evidence=(E1, E2), severity=Severity.HIGH)

    assert await persist_detection(repo, later, lambda: document(later), now=NOW) == "updated"

    alert = await stored(database, kind)
    assert repo.update_attempts == 2
    assert alert["count"] == 9
    assert alert["version"] == 2  # the competing write + ours


async def test_retry_exhaustion_raises_and_writes_nothing(
    database: AsyncDatabase[Document],
) -> None:
    kind = "repeated_failed_login"
    await create(AlertsRepository(database), kind)
    repo = Contended(database, times=10**6)  # someone always gets in first
    later = detection(kind, last_seen_s=60, count=9, evidence=(E1, E2), severity=Severity.HIGH)

    with pytest.raises(AlertMergeConflict):
        await persist_detection(repo, later, lambda: document(later), now=NOW)

    alert = await stored(database, kind)
    assert repo.update_attempts == MAX_MERGE_ATTEMPTS == 3
    assert alert["count"] == 3  # our merge was never persisted, and never reported as done
    assert alert["severity"] == "low"
    assert alert["evidence_event_ids"] == [E1]


async def test_an_assignee_change_bumps_the_version_so_a_stale_merge_retries(
    database: AsyncDatabase[Document],
) -> None:
    repo = AlertsRepository(database)
    kind = "repeated_failed_login"
    _, snapshot = await create(repo, kind)
    alert_id = snapshot["_id"]
    assert isinstance(alert_id, ObjectId)
    assert await repo.set_assignee(
        alert_id, None, {"assignee_id": "u1", "assignee_username": "ann", "updated_at": NOW}
    )

    later = detection(kind, last_seen_s=60, count=9, evidence=(E1, E2), severity=Severity.HIGH)
    outcome = await persist_detection(
        StaleReader(database, snapshot), later, lambda: document(later), now=NOW
    )

    alert = await stored(database, kind)
    assert outcome == "updated"
    assert alert["assignee_username"] == "ann"  # the assignment survived the merge
    assert alert["count"] == 9
    assert alert["version"] == 2
