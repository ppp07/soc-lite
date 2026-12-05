"""Every event the mapper can produce must pass the backend's real validation."""

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from soc_collector.config import SERVER_MAX_BATCH
from soc_collector.mapping import SOURCE_APPS, EventMapper
from soc_collector.parsers import ParserOptions
from soc_collector.redact import MAX_RAW
from tests.helpers import EVENT_FIELDS, map_fixture, settings

FIXTURE_NAMES = ["auth_iso.log", "auth_legacy.log", "auth_extra.log"]
# Every combination of the options that change what is emitted.
VARIANTS = [
    {},
    {"emit_preauth_close": True},
    {"include_raw": True},
    {"include_raw": True, "sudo_log_args": True, "emit_preauth_close": True},
    {"host_ip": "2001:db8::7"},
    {"host_ip": None},
]


def all_events(**overrides: Any) -> list[dict[str, Any]]:
    mapper = EventMapper(settings(**overrides))
    parser_options = ParserOptions(sudo_log_args=bool(overrides.get("sudo_log_args")))
    events: list[dict[str, Any]] = []
    for name in FIXTURE_NAMES:
        events += map_fixture(name, mapper, parser_options=parser_options)[0]
    return events


def test_the_collector_and_backend_agree_on_the_event_fields_and_limits(backend: Any) -> None:
    assert set(backend.schemas.EventIn.model_fields) == EVENT_FIELDS
    assert backend.schemas.MAX_RAW == MAX_RAW
    assert backend.schemas.MAX_DESCRIPTION == 1000
    assert backend.schemas.MAX_META_KEYS >= 15  # the most keys any single event carries
    assert backend.config.Settings.model_fields["ingest_max_batch_size"].default == SERVER_MAX_BATCH
    categories = {c.value for c in backend.schemas.Category}
    assert {"authentication", "process"} <= categories
    assert {"info", "low", "medium"} <= {s.value for s in backend.schemas.Severity}
    assert {"success", "failure", "unknown"} == {o.value for o in backend.schemas.Outcome}


@pytest.mark.parametrize("variant", VARIANTS, ids=lambda v: ",".join(v) or "defaults")
def test_every_generated_event_passes_the_real_event_in_validation(
    backend: Any, variant: dict[str, Any]
) -> None:
    events = all_events(**variant)
    assert len(events) >= 20
    for payload in events:
        event = backend.schemas.EventIn.model_validate(payload)
        assert event.timestamp.utcoffset() == timedelta(0)  # timezone-aware, UTC
        assert event.fingerprint == payload["fingerprint"]  # the exact idempotency key survives
        assert event.source_app in SOURCE_APPS
        assert event.source_ip  # always a real, validated address
        assert "raw" in payload if variant.get("include_raw") else "raw" not in payload
        assert (event.raw is not None) == bool(variant.get("include_raw"))


def test_backend_normalisation_keeps_the_username_and_ip_the_rules_read(backend: Any) -> None:
    for payload in all_events():
        event = backend.schemas.EventIn.model_validate(payload)
        # What the backend stores is what the detection rules read back.
        assert event.metadata.get("username") == payload["metadata"].get("username")
        assert str(event.source_ip) == payload["source_ip"]


def test_events_without_a_host_ip_are_still_valid_remote_events(backend: Any) -> None:
    events = all_events(host_ip=None)
    assert events
    assert {e["category"] for e in events} == {"authentication"}
    for payload in events:
        backend.schemas.EventIn.model_validate(payload)
        assert "destination_ip" not in payload


def _principal(backend: Any, allowed: list[str]) -> Any:
    record = backend.api_keys.ApiKeyRecord(
        id=str(backend.bson.ObjectId()),
        name="collector contract test",
        key_prefix="deadbeef",
        key_hash="0" * 64,
        scopes=[backend.api_keys.Scope.INGEST_WRITE],
        created_by="test",
        created_at=datetime.now(UTC),
        source_id=str(backend.bson.ObjectId()),
    )
    return backend.principal.IngestPrincipal(record, {"allowed_apps": allowed})


class _RecordingStore:
    def __init__(self, backend: Any) -> None:
        self.stored: list[Any] = []
        self._outcome = backend.repository.InsertOutcome

    async def store_batch(
        self, events: list[Any], *, source_key_id: str, source_id: str | None = None
    ) -> Any:
        self.stored += events
        return self._outcome(len(events), 0, [])


def _ingest(
    backend: Any, events: list[dict[str, Any]], allowed: list[str]
) -> tuple[Any, _RecordingStore]:
    store = _RecordingStore(backend)
    config = backend.config
    service = backend.ingest_service.IngestionService(
        config.Settings(_env_file=None, environment=config.Environment.TEST),
        store,
        backend.ratelimit.RateLimiter(100_000),
    )
    request = backend.ingest_schemas.IngestRequest(events=events)
    result = asyncio.run(service.ingest(request, _principal(backend, allowed)))
    return result, store


def test_a_source_registered_with_the_emitted_app_names_accepts_every_event(backend: Any) -> None:
    allowed = sorted(SOURCE_APPS)
    backend.sources.SourceCreate(name="lab-host-auth", kind="agent", allowed_apps=allowed)  # valid
    events = all_events(emit_preauth_close=True)
    result, store = _ingest(backend, events, allowed)
    assert (result.accepted, result.rejected, result.failed, result.errors) == (
        len(events),
        0,
        0,
        [],
    )
    assert len(store.stored) == len(events)


def test_allowed_apps_enforcement_is_real_and_the_emitted_set_is_exactly_what_is_needed(
    backend: Any,
) -> None:
    events = all_events()
    used = {e["source_app"] for e in events}
    assert used == {"sshd", "sudo", "su"}  # the fixtures exercise these; "pam" needs a non-sshd PAM
    narrow, _ = _ingest(backend, events, ["sshd"])
    assert narrow.rejected == sum(1 for e in events if e["source_app"] != "sshd") > 0
    assert {err.errors[0].loc[0] for err in narrow.errors} == {"source_app"}


def test_the_largest_batch_the_collector_may_send_is_accepted_and_one_more_is_not(
    backend: Any,
) -> None:
    base = all_events()
    batch = [base[i % len(base)] for i in range(SERVER_MAX_BATCH)]
    result, _ = _ingest(backend, batch, sorted(SOURCE_APPS))
    assert result.accepted == SERVER_MAX_BATCH
    with pytest.raises(backend.errors.PayloadTooLargeError):
        _ingest(backend, [*batch, batch[0]], sorted(SOURCE_APPS))


def test_validation_would_reject_a_bad_event_so_this_suite_can_fail(backend: Any) -> None:
    """Guards against a vacuous contract test: the same path really does reject bad input."""
    good = all_events()[0]
    for broken in (
        {**good, "source_ip": "not-an-ip"},
        {**good, "timestamp": "2026-12-03T19:00:00"},  # no timezone
        {**good, "timestamp": (datetime.now(UTC) + timedelta(hours=1)).isoformat()},
        {**good, "fingerprint": "has spaces"},
        {**good, "unexpected": 1},
        {**good, "metadata": {"a.b": 1}},
    ):
        with pytest.raises(Exception, match=r"."):
            backend.schemas.EventIn.model_validate(broken)
    result, _ = _ingest(backend, [{**good, "source_ip": "not-an-ip"}], sorted(SOURCE_APPS))
    assert result.rejected == 1
