"""Delivery semantics of the pipeline: confirm, then commit; never skip; stay bounded."""

import json
import logging
import os
import stat
import threading
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

import pytest

from soc_collector.config import RetryConfig
from soc_collector.errors import StateError
from soc_collector.metrics import Counter, Gauge
from soc_collector.pipeline import PipelineState
from soc_collector.sender import FailureKind, TransportError
from tests.conftest import FAKE_KEY
from tests.delivery_support import (
    FakeServer,
    Harness,
    SimulatedCrash,
    accept_then_lose,
    log_line,
    reply,
    result_body,
)


def make_lines(count: int) -> list[str]:
    return [log_line(i) for i in range(count)]


@pytest.fixture
def h(tmp_path: Path) -> Harness:
    return Harness(tmp_path)


def state_of(h: Harness) -> PipelineState:
    return h.pipeline.state  # (a call, so type checkers do not carry earlier assertions over)


def fingerprints(events: list[dict[str, Any]]) -> list[str]:
    return [e["fingerprint"] for e in events]


# --- success -------------------------------------------------------------------------------


def test_single_batch_is_delivered_then_committed(h: Harness) -> None:
    lines = make_lines(5)
    h.rig.write_lines(*lines)
    h.run_until_idle()
    assert len(h.server.requests) == 1
    assert len(h.server.stored) == 5
    assert h.checkpoint_offset() == h.line_end(5, lines)
    assert h.pipeline.state is PipelineState.RUNNING
    assert h.metrics.value(Counter.EVENTS_SENT) == 5
    assert h.metrics.value(Counter.CHECKPOINT_COMMITS) == 1


def test_multi_batch_commits_only_after_each_confirmation(tmp_path: Path) -> None:
    h = Harness(tmp_path, batch_size=100)
    lines = make_lines(250)
    h.rig.write_lines(*lines)
    seen: list[int] = []

    def spy(server: FakeServer, events: list[dict[str, Any]]) -> Any:
        seen.append(h.checkpoint_offset())  # the checkpoint at the moment the request arrives
        accepted, duplicates = server.store(events)
        return reply(201, result_body(accepted, duplicates))

    h.server.script = [spy, spy, spy]
    h.run_until_idle()
    assert [len(r.events) for r in h.server.requests] == [100, 100, 50]
    assert seen == [0, h.line_end(100, lines), h.line_end(200, lines)]
    assert h.checkpoint_offset() == h.line_end(250, lines)
    assert h.metrics.value(Counter.BATCHES_ACCEPTED) == 3
    assert h.metrics.value(Counter.CHECKPOINT_COMMITS) == 3


def test_lines_without_events_commit_with_the_neighbouring_batch(tmp_path: Path) -> None:
    h = Harness(tmp_path, batch_size=1)
    cron = "2026-12-03T19:00:00+00:00 host cron[1]: (root) CMD (run-parts /etc/cron.hourly)"
    lines = [make_lines(1)[0], cron, log_line(2), cron]
    h.rig.write_lines(*lines)
    seen: list[int] = []

    def spy(server: FakeServer, events: list[dict[str, Any]]) -> Any:
        seen.append(h.checkpoint_offset())
        accepted, duplicates = server.store(events)
        return reply(201, result_body(accepted, duplicates))

    h.server.script = [spy, spy]
    h.run_until_idle()
    # second request: the first event and the ignored line after it are already committed
    assert seen == [0, h.line_end(2, lines)]
    assert h.checkpoint_offset() == h.line_end(4, lines)
    assert h.metrics.value(Counter.LINES_IGNORED) == 2


def test_only_ignorable_lines_commit_without_any_request(h: Harness) -> None:
    cron = "2026-12-03T19:00:00+00:00 host cron[1]: (root) CMD (run-parts /etc/cron.hourly)"
    h.rig.write_lines(cron, cron)
    h.run_until_idle()
    assert h.server.requests == []
    assert h.checkpoint_offset() == h.line_end(2, [cron, cron])


def test_api_key_header_is_sent_and_never_leaked(
    h: Harness, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    h.rig.write_lines(*make_lines(3))
    h.server.script = [TransportError(FailureKind.TIMEOUT), reply(401, {"detail": "no"})]
    h.run_until_idle()
    h.clock.advance(10)
    h.run_until_idle()
    assert h.server.requests[0].headers["X-API-Key"] == FAKE_KEY
    assert h.pipeline.state is PipelineState.HALTED
    status = (h.status_dir / "delivery_status.json").read_text()
    leaks = [caplog.text, status, json.dumps(h.metrics.snapshot()), repr(h.pipeline.__dict__)]
    assert all(FAKE_KEY not in text for text in leaks)
    assert "soclite_deadbeef" not in caplog.text


# --- transient failures --------------------------------------------------------------------

TRANSIENT = [
    pytest.param(TransportError(FailureKind.TIMEOUT), id="timeout"),
    pytest.param(TransportError(FailureKind.NETWORK), id="connection-failure"),
    pytest.param(reply(429, {"detail": "slow down"}), id="429"),
    pytest.param(reply(500, {}), id="500"),
    pytest.param(reply(502, b"<html>bad gateway</html>"), id="502"),
    pytest.param(reply(503, result_body(failed=5), Retry_After="5"), id="503"),
    pytest.param(reply(504, b""), id="504"),
    pytest.param(reply(408, b""), id="408"),
    pytest.param(reply(207, result_body(accepted=2, failed=3)), id="207-storage-failure"),
]


@pytest.mark.parametrize("failure", TRANSIENT)
def test_transient_failure_retries_with_the_same_events_and_then_commits(
    h: Harness, failure: Any
) -> None:
    lines = make_lines(5)
    h.rig.write_lines(*lines)
    h.server.script = [failure]
    h.pipeline.step()
    assert len(h.server.requests) == 1
    assert h.checkpoint_offset() == 0  # nothing confirmed: nothing committed
    assert h.pipeline.state is PipelineState.BACKING_OFF
    assert h.pipeline.pending_events == 5
    h.pipeline.step()  # too early: no request is made
    assert len(h.server.requests) == 1
    h.clock.advance(10)
    h.run_until_idle()
    assert len(h.server.requests) == 2
    assert fingerprints(h.server.requests[0].events) == fingerprints(h.server.requests[1].events)
    assert h.checkpoint_offset() == h.line_end(5, lines)
    assert state_of(h) is PipelineState.RUNNING
    assert h.metrics.value(Counter.RETRY_ATTEMPTS) == 1


def test_a_response_lost_after_the_server_stored_the_batch_is_resent_as_duplicates(
    h: Harness,
) -> None:
    h.rig.write_lines(*make_lines(5))
    h.server.script = [accept_then_lose(TransportError(FailureKind.TIMEOUT))]
    h.pipeline.step()
    assert len(h.server.stored) == 5
    assert h.checkpoint_offset() == 0  # the server has them, but we were never told
    h.clock.advance(10)
    h.run_until_idle()
    assert len(h.server.stored) == 5  # stored once
    assert h.metrics.value(Counter.EVENTS_DUPLICATE) == 5
    assert h.metrics.value(Counter.EVENTS_SENT) == 0
    assert h.checkpoint_offset() > 0


# --- Retry-After ---------------------------------------------------------------------------


def wait_after_failure(h: Harness, response: Any) -> float:
    h.rig.write_lines(*make_lines(2))
    h.server.script = [response]
    return h.pipeline.step().wait_seconds


def test_retry_after_seconds_is_honoured(h: Harness) -> None:
    assert wait_after_failure(h, reply(429, {}, Retry_After="30")) == 30
    h.clock.advance(29)
    h.pipeline.step()
    assert len(h.server.requests) == 1
    h.clock.advance(1)
    h.run_until_idle()
    assert len(h.server.requests) == 2


def test_retry_after_http_date_is_honoured(h: Harness) -> None:
    when = format_datetime(datetime.now(UTC) + timedelta(seconds=45), usegmt=True)
    assert 40 <= wait_after_failure(h, reply(429, {}, Retry_After=when)) <= 46


@pytest.mark.parametrize("value", ["soon", "-5", "1.5", "", "Wed, 99 Foo 2026", "0x10"])
def test_invalid_retry_after_falls_back_to_backoff(h: Harness, value: str) -> None:
    assert wait_after_failure(h, reply(429, {}, Retry_After=value)) == 1  # base delay


def test_retry_after_is_capped(h: Harness) -> None:
    assert wait_after_failure(h, reply(429, {}, Retry_After="100000")) == 300


def test_retry_after_never_shortens_the_backoff(h: Harness) -> None:
    h.rig.write_lines(*make_lines(2))
    h.server.script = [reply(429, {}, Retry_After="0"), reply(429, {}, Retry_After="0")]
    assert h.pipeline.step().wait_seconds == 1
    h.clock.advance(1)
    assert h.pipeline.step().wait_seconds == 2


# --- bounded retries, stalls, recovery, backpressure ---------------------------------------


def test_backoff_grows_and_is_capped(h: Harness) -> None:
    h.rig.write_lines(*make_lines(2))
    h.server.script = [TransportError(FailureKind.NETWORK)] * 12
    waits = []
    for _ in range(10):
        waits.append(h.pipeline.step().wait_seconds)
        h.clock.advance(waits[-1])
    assert waits == [1, 2, 4, 8, 8, 8, 8, 8, 8, 8]  # exponential, capped at max_delay_seconds


def test_stalls_visibly_then_recovers_when_the_server_returns(h: Harness) -> None:
    lines = make_lines(4)
    h.rig.write_lines(*lines)
    h.server.script = [TransportError(FailureKind.NETWORK)] * 4
    states = []
    for _ in range(4):
        states.append(h.pipeline.step())
        h.clock.advance(states[-1].wait_seconds)
    assert [s.state for s in states] == [
        PipelineState.BACKING_OFF,
        PipelineState.BACKING_OFF,
        PipelineState.STALLED,  # max_attempts (3) consecutive failures
        PipelineState.STALLED,
    ]
    assert h.checkpoint_offset() == 0
    assert h.metrics.value(Counter.DELIVERY_FAILURES, FailureKind.NETWORK) == 4
    h.run_until_idle()  # the script is exhausted: the server answers again
    assert h.pipeline.state is PipelineState.RUNNING
    assert len(h.server.stored) == 4
    assert h.checkpoint_offset() == h.line_end(4, lines)
    assert h.metrics.value(Counter.BATCHES_ACCEPTED) == 1
    assert h.metrics.value(Counter.RETRY_ATTEMPTS) == 4


def test_backpressure_stops_reading_while_a_batch_is_unconfirmed(tmp_path: Path) -> None:
    h = Harness(tmp_path, max_lines=20)
    h.rig.write_lines(*make_lines(100))
    h.server.script = [TransportError(FailureKind.TIMEOUT)] * 5
    h.pipeline.step()
    read_so_far = h.rig.tailer.read_offset
    assert h.pipeline.pending_events == 20  # one poll's worth, never more
    h.rig.write_lines(*make_lines(50))
    for _ in range(3):
        h.pipeline.step()
        h.clock.advance(0.1)
    assert h.rig.tailer.read_offset == read_so_far  # reading paused
    assert h.rig.tailer.in_flight == 20
    assert h.metrics.snapshot()["gauges"][Gauge.POLLING_PAUSED] == 1
    h.settle()
    assert len(h.server.stored) == 150  # nothing dropped
    assert h.pipeline.pending_events == 0


def test_a_restart_while_backing_off_resends_the_same_fingerprints(h: Harness) -> None:
    lines = make_lines(6)
    h.rig.write_lines(*lines)
    h.server.script = [TransportError(FailureKind.TIMEOUT)]
    h.pipeline.step()
    before = fingerprints(h.server.requests[0].events)
    h.restart()  # process killed while waiting to retry
    h.run_until_idle()
    assert fingerprints(h.server.requests[1].events) == before
    assert len(h.server.stored) == 6
    assert h.checkpoint_offset() == h.line_end(6, lines)


# --- crash after acceptance, before the checkpoint ------------------------------------------


def test_crash_after_the_server_accepted_but_before_the_checkpoint(
    h: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = make_lines(7)
    h.rig.write_lines(*lines)

    def die(_position: object) -> None:
        raise SimulatedCrash

    monkeypatch.setattr(h.rig.tailer, "commit", die)
    with pytest.raises(SimulatedCrash):
        h.pipeline.step()
    assert len(h.server.stored) == 7  # accepted by the server...
    assert h.checkpoint_offset() == 0  # ...but the checkpoint never moved
    sent = fingerprints(h.server.requests[0].events)

    h.restart()
    h.run_until_idle()
    assert fingerprints(h.server.requests[1].events) == sent  # identical fingerprints
    assert len(h.server.stored) == 7  # still exactly once on the server
    assert h.metrics.value(Counter.EVENTS_DUPLICATE) == 7
    assert h.metrics.value(Counter.EVENTS_SENT) == 0
    assert h.checkpoint_offset() == h.line_end(7, lines)


def test_crash_between_batches_resends_only_the_unconfirmed_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = Harness(tmp_path, batch_size=10)
    lines = make_lines(30)
    h.rig.write_lines(*lines)
    real = h.rig.tailer.commit
    commits = []

    def die_on_second(position: Any) -> None:
        commits.append(position)
        if len(commits) == 2:
            raise SimulatedCrash
        real(position)

    monkeypatch.setattr(h.rig.tailer, "commit", die_on_second)
    with pytest.raises(SimulatedCrash):
        h.pipeline.step()
    assert len(h.server.stored) == 20
    assert h.checkpoint_offset() == h.line_end(10, lines)
    h.restart()
    h.run_until_idle()
    assert len(h.server.stored) == 30
    assert h.metrics.value(Counter.EVENTS_DUPLICATE) == 10  # only batch two came again
    assert h.metrics.value(Counter.EVENTS_SENT) == 10  # (counters restart with the process)
    assert h.checkpoint_offset() == h.line_end(30, lines)


def test_a_failed_checkpoint_write_is_retried_without_resending(
    h: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = make_lines(5)
    h.rig.write_lines(*lines)
    real = h.rig.tailer.commit
    failures = [StateError("disk full")]

    def flaky(position: Any) -> None:
        if failures:
            raise failures.pop()
        real(position)

    monkeypatch.setattr(h.rig.tailer, "commit", flaky)
    h.pipeline.step()
    assert len(h.server.requests) == 1
    assert h.checkpoint_offset() == 0
    assert h.pipeline.state is PipelineState.BACKING_OFF
    assert h.metrics.value(Counter.CHECKPOINT_COMMIT_ERRORS) == 1
    h.clock.advance(5)
    h.run_until_idle()
    assert len(h.server.requests) == 1  # the commit was retried; the batch was not resent
    assert h.checkpoint_offset() == h.line_end(5, lines)
    assert state_of(h) is PipelineState.RUNNING


# --- permanent failures: halt, never skip ----------------------------------------------------

PERMANENT = [
    pytest.param(reply(401, {"detail": "bad key"}), FailureKind.AUTH_REJECTED, id="401"),
    pytest.param(reply(403, {"detail": "scope"}), FailureKind.AUTH_REJECTED, id="403"),
    pytest.param(reply(400, {}), FailureKind.CLIENT_ERROR, id="400"),
    pytest.param(reply(404, b"not found"), FailureKind.CLIENT_ERROR, id="404"),
    pytest.param(reply(405, b""), FailureKind.CLIENT_ERROR, id="405"),
    pytest.param(reply(422, result_body(rejected=5)), FailureKind.EVENTS_REJECTED, id="422"),
    pytest.param(reply(422, b"garbage"), FailureKind.EVENTS_REJECTED, id="422-garbage"),
    pytest.param(
        reply(207, result_body(accepted=3, rejected=2)), FailureKind.EVENTS_REJECTED, id="207"
    ),
    pytest.param(reply(302, b"", Location="https://evil.example/"), FailureKind.REDIRECT, id="302"),
]


@pytest.mark.parametrize(("response", "kind"), PERMANENT)
def test_permanent_failure_halts_without_committing_or_skipping(
    h: Harness, response: Any, kind: FailureKind
) -> None:
    lines = make_lines(5)
    h.rig.write_lines(*lines)
    h.server.script = [response]
    h.pipeline.step()
    assert h.pipeline.state is PipelineState.HALTED
    assert h.pipeline.halt_reason is kind
    assert h.checkpoint_offset() == 0
    assert h.pipeline.pending_events == 5  # held, not discarded
    h.clock.advance(1000)
    for _ in range(5):
        h.pipeline.step()
    assert len(h.server.requests) == 1  # no retry loop against a permanent error

    status = json.loads((h.status_dir / "delivery_status.json").read_text())
    assert status["state"] == "halted"
    assert status["halt_reason"] == kind.value
    assert status["operator_action"]
    mode = stat.S_IMODE(os.stat(h.status_dir / "delivery_status.json").st_mode)
    assert mode == 0o600

    h.restart()  # the operator fixed the cause and restarted: everything is resent
    h.run_until_idle()
    assert len(h.server.stored) == 5
    assert h.checkpoint_offset() == h.line_end(5, lines)


def test_partial_rejection_recovery_counts_the_already_stored_events_as_duplicates(
    h: Harness,
) -> None:
    h.rig.write_lines(*make_lines(5))

    def store_three_reject_two(server: FakeServer, events: list[dict[str, Any]]) -> Any:
        server.store(events[:3])
        return reply(207, result_body(accepted=3, rejected=2))

    h.server.script = [store_three_reject_two]
    h.pipeline.step()
    assert h.pipeline.state is PipelineState.HALTED
    assert h.metrics.value(Counter.EVENTS_REJECTED) == 2
    h.restart()
    h.run_until_idle()
    assert h.metrics.value(Counter.EVENTS_DUPLICATE) == 3
    assert h.metrics.value(Counter.EVENTS_SENT) == 2
    assert len(h.server.stored) == 5


def test_rejected_field_names_are_reported_from_a_fixed_vocabulary(h: Harness) -> None:
    h.rig.write_lines(*make_lines(2))
    body = result_body(rejected=2)
    body["errors"] = [
        {"index": 0, "errors": [{"loc": ["source_app"], "msg": "not allowed"}]},
        {"index": 1, "errors": [{"loc": ["secret_user_text_zq9"], "msg": "x"}]},
    ]
    h.server.script = [reply(207, body)]
    h.pipeline.step()
    status = json.loads((h.status_dir / "delivery_status.json").read_text())
    assert status["rejected_fields"] == ["source_app", "other"]
    assert "secret_user_text_zq9" not in json.dumps(status)


def test_an_auth_failure_is_not_probed_again(h: Harness) -> None:
    h.rig.write_lines(*make_lines(2))
    h.server.script = [reply(401, {})]
    h.pipeline.step()
    h.clock.advance(3600)
    for _ in range(10):
        h.pipeline.step()
    assert len(h.server.requests) == 1  # failed logins are audited server-side: do not repeat them


# --- malformed and unexpected responses --------------------------------------------------------

MALFORMED = [
    pytest.param(
        reply(201, b"<html>captive portal</html>"), FailureKind.MALFORMED_RESPONSE, id="html"
    ),
    pytest.param(reply(201, b""), FailureKind.MALFORMED_RESPONSE, id="empty"),
    pytest.param(reply(201, []), FailureKind.MALFORMED_RESPONSE, id="array"),
    pytest.param(reply(201, {}), FailureKind.MALFORMED_RESPONSE, id="no-counts"),
    pytest.param(
        reply(201, result_body(accepted=4)), FailureKind.MALFORMED_RESPONSE, id="short-count"
    ),
    pytest.param(
        reply(201, result_body(accepted=9)), FailureKind.MALFORMED_RESPONSE, id="long-count"
    ),
    pytest.param(
        reply(201, result_body(accepted=3, rejected=2)),
        FailureKind.MALFORMED_RESPONSE,
        id="201-rejected",
    ),
    pytest.param(
        reply(201, result_body(accepted=-1, duplicates=6)),
        FailureKind.MALFORMED_RESPONSE,
        id="negative",
    ),
    pytest.param(reply(201, result_body(accepted=True)), FailureKind.MALFORMED_RESPONSE, id="bool"),
    pytest.param(
        reply(201, b'{"accepted": NaN, "duplicates": 0, "rejected": 0}'),
        FailureKind.MALFORMED_RESPONSE,
        id="nan",
    ),
    pytest.param(
        reply(207, result_body(accepted=5)), FailureKind.MALFORMED_RESPONSE, id="207-all-fine"
    ),
    pytest.param(reply(200, result_body(accepted=5)), FailureKind.UNEXPECTED_STATUS, id="200"),
    pytest.param(reply(202, {}), FailureKind.UNEXPECTED_STATUS, id="202"),
    pytest.param(reply(204, b""), FailureKind.UNEXPECTED_STATUS, id="204"),
    pytest.param(reply(201, b"x" * (300 * 1024)), FailureKind.MALFORMED_RESPONSE, id="oversized"),
]


@pytest.mark.parametrize(("response", "kind"), MALFORMED)
def test_an_unusable_answer_is_not_a_confirmation(
    h: Harness, response: Any, kind: FailureKind
) -> None:
    h.rig.write_lines(*make_lines(5))
    h.server.script = [response] * 3
    for _ in range(3):  # max_attempts
        h.pipeline.step()
        assert h.checkpoint_offset() == 0
        h.clock.advance(100)
    assert h.pipeline.state is PipelineState.HALTED  # bounded: it does not retry for ever
    assert h.pipeline.halt_reason is kind
    assert h.checkpoint_offset() == 0
    assert h.metrics.value(Counter.BATCHES_ACCEPTED) == 0
    assert len(h.server.requests) == 3


def test_a_malformed_answer_that_recovers_is_just_a_retry(h: Harness) -> None:
    lines = make_lines(3)
    h.rig.write_lines(*lines)
    h.server.script = [reply(201, b"<html>")]
    h.pipeline.step()
    h.clock.advance(10)
    h.run_until_idle()
    assert h.pipeline.state is PipelineState.RUNNING
    assert h.checkpoint_offset() == h.line_end(3, lines)


# --- batch size limits and splitting -------------------------------------------------------------


def test_a_413_halves_the_batch_until_it_fits(tmp_path: Path) -> None:
    h = Harness(tmp_path, batch_size=100)
    h.rig.write_lines(*make_lines(100))

    def limit_30(server: FakeServer, events: list[dict[str, Any]]) -> Any:
        if len(events) > 30:
            return reply(413, {"detail": "too large"})
        accepted, duplicates = server.store(events)
        return reply(201, result_body(accepted, duplicates))

    h.server.script = [limit_30, limit_30]  # 100 -> 50 -> 25
    h.run_until_idle()
    assert [len(r.events) for r in h.server.requests] == [100, 50, 25, 25, 25, 25]
    assert len(h.server.stored) == 100
    assert h.metrics.value(Counter.BATCH_SPLITS) == 2
    assert h.metrics.value(Counter.DELIVERY_FAILURES) == 0


def test_a_single_event_that_is_too_large_halts_instead_of_being_dropped(h: Harness) -> None:
    h.rig.write_lines(*make_lines(1))
    h.server.script = [reply(413, {})]
    h.pipeline.step()
    assert h.pipeline.state is PipelineState.HALTED
    assert h.pipeline.halt_reason is FailureKind.PAYLOAD_TOO_LARGE
    assert h.checkpoint_offset() == 0


@pytest.mark.parametrize("size", [0, 501, -1])
def test_batch_size_is_validated(tmp_path: Path, size: int) -> None:
    with pytest.raises(ValueError, match="batch_size"):
        Harness(tmp_path, batch_size=size)


def test_the_largest_batch_is_500(tmp_path: Path) -> None:
    h = Harness(tmp_path, batch_size=500, max_lines=2000)
    h.rig.write_lines(*make_lines(1200))
    h.run_until_idle()
    assert [len(r.events) for r in h.server.requests] == [500, 500, 200]


# --- metrics --------------------------------------------------------------------------------------


def test_counters_describe_what_happened(tmp_path: Path) -> None:
    h = Harness(tmp_path, host_ip=None)
    pam = (
        "2026-12-03T19:00:00+00:00 host sshd[5]: pam_unix(sshd:auth): authentication failure; "
        "logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.1  user=root"
    )
    sudo = "2026-12-03T19:00:00+00:00 host sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/ls"
    cron = "2026-12-03T19:00:00+00:00 host cron[1]: (root) CMD (run-parts /etc/cron.hourly)"
    h.rig.write_lines(log_line(0), log_line(1), log_line(2), pam, sudo, cron)
    h.run_until_idle()
    m = h.metrics
    assert m.value(Counter.LINES_READ) == 6
    assert m.value(Counter.RECORDS_PARSED, "ssh_failed") == 3
    assert m.value(Counter.LINES_SUPPRESSED, "pam_sshd_duplicate") == 1
    assert m.value(Counter.EVENTS_DROPPED, "unpublishable_no_host_ip") == 1
    assert m.value(Counter.LINES_IGNORED) == 1
    assert m.value(Counter.EVENTS_QUEUED) == 3
    assert m.value(Counter.EVENTS_SENT) == 3
    assert m.value(Counter.BATCHES_ATTEMPTED) == 1
    assert m.value(Counter.BATCHES_ACCEPTED) == 1
    assert m.value(Counter.HTTP_RESPONSES, "2xx") == 1
    assert m.value(Counter.RETRY_ATTEMPTS) == 0
    assert m.value(Counter.CHECKPOINT_COMMITS) == 1


def test_http_status_classes_and_failures_are_counted(h: Harness) -> None:
    h.rig.write_lines(*make_lines(2))
    h.server.script = [
        reply(429, {}),
        reply(503, result_body(failed=2)),
        TransportError(FailureKind.TIMEOUT),
    ]
    for _ in range(4):
        h.pipeline.step()
        h.clock.advance(100)
    m = h.metrics
    assert m.value(Counter.HTTP_RESPONSES, "4xx") == 1
    assert m.value(Counter.HTTP_RESPONSES, "5xx") == 1
    assert m.value(Counter.HTTP_RESPONSES, "none") == 1
    assert m.value(Counter.HTTP_RESPONSES, "2xx") == 1
    assert m.value(Counter.DELIVERY_FAILURES, FailureKind.RATE_LIMITED) == 1
    assert m.value(Counter.DELIVERY_FAILURES, FailureKind.SERVER_ERROR) == 1
    assert m.value(Counter.DELIVERY_FAILURES, FailureKind.TIMEOUT) == 1
    assert m.value(Counter.BATCHES_ATTEMPTED) == 4
    assert m.value(Counter.RETRY_ATTEMPTS) == 3


def test_a_rotation_gap_is_counted_and_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING)
    h = Harness(tmp_path, max_lines=10)
    h.rig.write_lines(*make_lines(50))
    h.pipeline.step()  # reads and delivers 10 lines only
    h.rig.log.write_bytes(b"")  # truncated in place without a copy: the unread 40 are gone
    h.rig.write_lines(*make_lines(3))
    h.run_until_idle()
    assert h.metrics.value(Counter.ROTATION_GAPS) >= 1
    assert h.metrics.value(Counter.SOURCE_NOTICES, "rotation_gap") >= 1
    assert "rotation_gap" in caplog.text


def test_metric_series_stay_bounded_and_carry_no_log_content(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    h = Harness(tmp_path, max_lines=1000)
    h.rig.write_lines(
        *(log_line(i, user=f"zq9user{i}", ip=f"192.0.2.{i % 250 + 1}") for i in range(5))
    )
    h.run_until_idle()
    baseline = h.metrics.series_count()
    h.rig.write_lines(
        *(log_line(i, user=f"zq9user{i}", ip=f"203.0.113.{i % 250 + 1}") for i in range(5, 900))
    )
    h.run_until_idle(max_steps=200)
    assert h.metrics.series_count() == baseline  # 900 distinct users/IPs, no new series
    dump = json.dumps(h.metrics.snapshot()) + (h.status_dir / "delivery_status.json").read_text()
    for needle in ("zq9user", "192.0.2.", "203.0.113.", "root", FAKE_KEY, "Failed password"):
        assert needle not in dump
        assert needle not in caplog.text


# --- running ---------------------------------------------------------------------------------------


def test_run_stops_when_delivery_halts(h: Harness) -> None:
    h.rig.write_lines(*make_lines(2))
    h.server.script = [reply(401, {})]
    final = h.pipeline.run(threading.Event(), idle_seconds=0.01)
    assert final is PipelineState.HALTED


def test_run_stops_on_request_even_while_backing_off(h: Harness) -> None:
    h.rig.write_lines(*make_lines(2))
    h.server.script = [TransportError(FailureKind.NETWORK)] * 100
    event = threading.Event()
    stop = threading.Timer(0.2, event.set)
    stop.start()
    try:
        final = h.pipeline.run(event, idle_seconds=0.01)
    finally:
        stop.cancel()
    assert final is PipelineState.BACKING_OFF
    assert h.checkpoint_offset() == 0


def test_retry_config_is_applied(tmp_path: Path) -> None:
    retry = RetryConfig(max_attempts=2, base_delay_seconds=3, max_delay_seconds=5, jitter=0)
    h = Harness(tmp_path, retry=retry)
    h.rig.write_lines(*make_lines(2))
    h.server.script = [TransportError(FailureKind.NETWORK)] * 3
    assert h.pipeline.step().wait_seconds == 3
    h.clock.advance(3)
    report = h.pipeline.step()
    assert report.state is PipelineState.STALLED
    assert report.wait_seconds == 5
