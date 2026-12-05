"""7.4 Failure and recovery against the real stack: backend paused/stopped, MongoDB unreachable,
network cut, real HTTP 429, signals during an outage, and a permanent halt.

Common claims, checked in every scenario: nothing is lost, nothing is stored twice (counted exactly
through the real API), and the checkpoint never moves past a line the server has not confirmed.
"""

import json
import secrets
import time
from collections.abc import Iterator
from typing import Any

import pytest

from tests.lab.labkit.env import BACKEND, MONGO, NETWORK, UBUNTU, Lab
from tests.lab.labkit.target import STATE_DIR, Target, wait_until
from tests.lab.rotator import Rotator
from tests.lab.scenario import observe, wait_delivered

HEALTH = [
    "python",
    "-c",
    "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=2)",
]


def tag() -> str:
    return "f" + secrets.token_hex(3)


def checkpoint_offset(t: Target) -> int:
    out = t.sh(f"cat {STATE_DIR}/checkpoint.json", user="soc-collector", check=False).stdout
    found: list[int] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "offset" and isinstance(value, int):
                    found.append(value)
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(json.loads(out))
    return max(found, default=0)


def log_size(t: Target) -> int:
    return int(t.sh("stat -c %s /var/log/auth.log").stdout.strip())


def counters(t: Target) -> dict[str, Any]:
    found: dict[str, Any] = t.status().get("counters", {})
    return found


def start_fresh(lab: Lab, t: Target, key: str | None = None, **kw: Any) -> str:
    """A collector with its own key, no backfill, caught up to the end of the log."""
    if t.alive():
        t.signal("CONT")
        t.signal("TERM")
        t.exit_code()
    api_key = key or lab.new_ingest_key()
    t.configure_collector(api_key, from_start=False, **kw)
    t.wipe_collector_state()
    t.start_collector()
    return api_key


@pytest.fixture
def ctl(lab: Lab, ubuntu: Target) -> Iterator[Rotator]:
    start_fresh(lab, ubuntu)
    yield Rotator(lab, ubuntu)
    for container in (BACKEND, MONGO):  # never leave a fault behind for the next test
        lab.docker.call("unpause", container, check=False)
    lab.docker.call("network", "connect", NETWORK, MONGO, check=False)
    lab.docker.call("network", "connect", NETWORK, UBUNTU, check=False)
    lab.docker.call("start", BACKEND, check=False)
    lab.wait_for(BACKEND, HEALTH)
    if ubuntu.alive():
        ubuntu.signal("CONT")
        ubuntu.signal("TERM")
        ubuntu.exit_code()


def failures_recorded(t: Target, scenario: str) -> int:
    assert wait_until(lambda: sum(counters(t).get("delivery_failures", {}).values()) >= 1, 40)
    c = counters(t)
    observe(
        f"failure.{scenario}",
        {
            "delivery_failures": c["delivery_failures"],
            "http": c["http_responses"],
            "state": t.status().get("state"),
        },
    )
    return sum(c["delivery_failures"].values())


def stalled_then_recovers(t: Target) -> None:
    assert wait_until(lambda: t.status().get("state") in ("stalled", "backing_off"), 60), (
        f"the collector never noticed the outage: {t.status().get('state')}"
    )


def test_a_paused_backend_stalls_delivery_without_moving_the_checkpoint_then_recovers(
    lab: Lab, ctl: Rotator
) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("pause", BACKEND)  # frozen: connections hang until the client times out
    try:
        users = ctl.emit(p, 0, 30)
        stalled_then_recovers(t)
        assert checkpoint_offset(t) == base  # nothing confirmed, nothing committed
        assert failures_recorded(t, "backend_paused") >= 1
        assert t.alive()  # a transient failure never kills the collector
    finally:
        lab.docker.call("unpause", BACKEND)
    ctl.assert_exactly(p, users)  # exactly once, even though timed-out requests may have landed
    wait_delivered(t, at_least=1)
    assert checkpoint_offset(t) == log_size(t)
    assert t.status()["state"] == "running"


def test_a_stopped_backend_is_retried_until_it_returns(lab: Lab, ctl: Rotator) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("stop", "-t", "5", BACKEND)
    try:
        users = ctl.emit(p, 0, 25)
        stalled_then_recovers(t)
        assert checkpoint_offset(t) == base
        assert failures_recorded(t, "backend_stopped") >= 1
    finally:
        lab.docker.call("start", BACKEND)
        lab.wait_for(BACKEND, HEALTH)
    ctl.assert_exactly(p, users)
    assert checkpoint_offset(t) == log_size(t)


def test_mongodb_unreachable_surfaces_as_a_retryable_server_error(lab: Lab, ctl: Rotator) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("network", "disconnect", NETWORK, MONGO)  # data is kept; only the route is cut
    try:
        users = ctl.emit(p, 0, 25)
        stalled_then_recovers(t)
        assert checkpoint_offset(t) == base
        assert failures_recorded(t, "mongodb_cut") >= 1, counters(
            t
        )  # a 5xx or a timeout: both are retryable
    finally:
        lab.docker.call("network", "connect", NETWORK, MONGO)
    lab.wait_for(BACKEND, HEALTH)
    ctl.assert_exactly(p, users, timeout=90)
    assert checkpoint_offset(t) == log_size(t)


def test_a_network_cut_on_the_collector_host_is_survived(lab: Lab, ctl: Rotator) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("network", "disconnect", NETWORK, UBUNTU)
    try:
        users = ctl.emit(p, 0, 25)  # still written locally by the host's own rsyslog
        stalled_then_recovers(t)
        assert checkpoint_offset(t) == base
        failures_recorded(t, "collector_network_cut")
    finally:
        lab.docker.call("network", "connect", NETWORK, UBUNTU)
    ctl.assert_exactly(p, users, timeout=90)
    assert checkpoint_offset(t) == log_size(t)
    assert t.alive()


def test_sigterm_during_an_outage_exits_cleanly_and_a_restart_delivers_exactly_once(
    lab: Lab, ctl: Rotator
) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("pause", BACKEND)
    try:
        users = ctl.emit(p, 0, 20)
        stalled_then_recovers(t)
        t.signal("TERM")
        code = t.exit_code(timeout=40)
        assert code == 0, t.run_log()[-500:]
        assert checkpoint_offset(t) == base  # unconfirmed lines are not acknowledged
    finally:
        lab.docker.call("unpause", BACKEND)
    t.start_collector()
    ctl.assert_exactly(p, users)
    assert checkpoint_offset(t) == log_size(t)


def test_sigkill_during_an_outage_then_restart_delivers_exactly_once(
    lab: Lab, ctl: Rotator
) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("pause", BACKEND)
    try:
        users = ctl.emit(p, 0, 20)
        stalled_then_recovers(t)
        t.signal("KILL")
        assert t.exit_code() == 137
        assert checkpoint_offset(t) == base
    finally:
        lab.docker.call("unpause", BACKEND)
    t.start_collector()
    ctl.assert_exactly(p, users)
    assert checkpoint_offset(t) == log_size(t)
    time.sleep(1)


def test_a_real_429_is_waited_out_with_retry_after_and_nothing_is_lost(
    lab: Lab, ctl: Rotator
) -> None:
    """The backend allows 600 events per minute per key. Send 700 in one go."""
    t, p = ctl.t, tag()
    users = ctl.emit(p, 0, 700)
    ctl.assert_exactly(p, users, timeout=150)
    c = counters(t)
    observe(
        "failure.rate_limit_700",
        {
            "delivery_failures": c["delivery_failures"],
            "http": c["http_responses"],
            "events_sent": c["events_sent"],
            "retry_attempts": c["retry_attempts"],
        },
    )
    assert c["delivery_failures"].get("rate_limited", 0) >= 1, c["delivery_failures"]
    assert c["events_rejected"] == 0
    assert t.status()["state"] in ("running", "backing_off")
    wait_delivered(t, at_least=1)
    assert checkpoint_offset(t) == log_size(t)


def test_a_source_that_does_not_allow_sshd_halts_with_exit_5_and_recovers_without_loss(
    lab: Lab, ubuntu: Target
) -> None:
    t, p = ubuntu, tag()
    restricted = lab.new_ingest_key(allowed_apps=["nginx"])  # the real backend rejects sshd events
    start_fresh(lab, t, restricted)
    rot = Rotator(lab, t)
    base = checkpoint_offset(t)
    users = rot.emit(p, 0, 12)
    assert t.exit_code(timeout=40) == 5  # permanent: never auto-restarted
    status = t.status()
    assert status["state"] == "halted"
    assert status["halt_reason"] == "events_rejected"
    assert "source_app" in status["rejected_fields"]
    assert checkpoint_offset(t) == base  # not acknowledged, not skipped
    assert rot.stored(p) == []
    shown = t.collector_command("status", "--state-dir", STATE_DIR)
    assert shown.returncode == 5
    assert "HALTED" in shown.stdout
    assert restricted not in shown.stdout + shown.stderr + t.run_log()
    # An operator fixes the cause (a normal API call), then restarts: every line arrives once.
    sources = lab.api("GET", "/sources").json()
    items = sources["items"] if isinstance(sources, dict) else sources
    source = next(s for s in items if s["allowed_apps"] == ["nginx"])
    assert (
        lab.api(
            "PATCH", f"/sources/{source['id']}", body={"allowed_apps": ["nginx", "sshd"]}
        ).status
        == 200
    )
    t.start_collector()
    rot.assert_exactly(p, users)
    assert checkpoint_offset(t) == log_size(t)
    t.signal("TERM")
    t.exit_code()
