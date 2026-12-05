"""7.5 TLS verification (a temporary lab CA, no silent fallback) and real IPv6 capture."""

import secrets
from collections.abc import Iterator
from typing import Any

import pytest

from tests.lab.labkit.env import ATTACKER, Lab
from tests.lab.labkit.target import CA_FILE, STATE_DIR, TLS_URL, Target, wait_until
from tests.lab.rotator import Rotator
from tests.lab.scenario import observe, wait_delivered


@pytest.fixture
def host(lab: Lab, ubuntu: Target) -> Iterator[Target]:
    yield ubuntu
    if ubuntu.alive():
        ubuntu.signal("CONT")
        ubuntu.signal("TERM")
        ubuntu.exit_code()
    ubuntu.install_lab_ca()  # always restore the real lab CA for whoever runs next


def attempt(lab: Lab, t: Target, url: str) -> tuple[Rotator, str, list[str], str]:
    """Write tagged lines, start a collector configured for ``url``; return what is needed."""
    rot = Rotator(lab, t)
    # Start from an empty log: ``from_start`` re-reads everything, and by now earlier modules have
    # left hundreds of lines, enough to hit the backend's real rate limit (HTTP 429, honoured by
    # the collector with a 60 s Retry-After) before this test's own six lines are sent.
    t.sh(f": > {t.logfile}")
    prefix = "t" + secrets.token_hex(3)
    users = rot.emit(prefix, 0, 6)
    key = lab.new_ingest_key()
    t.configure_collector(key, url=url, from_start=True)
    t.wipe_collector_state()
    t.start_collector_expect_failure()
    return rot, prefix, users, key


def install_decoy_ca(t: Target) -> None:
    t.sh(
        "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=decoy "
        "-keyout /tmp/decoy.key -out /tmp/decoy.pem >/dev/null 2>&1"
        f" && cp /tmp/decoy.pem {CA_FILE} && chmod 0644 {CA_FILE}"
    )


@pytest.mark.parametrize(
    ("case", "url", "decoy_ca"),
    [
        ("untrusted_ca", TLS_URL, True),  # a valid server, but its CA is not in the trust store
        (
            "wrong_name",
            "https://soccollab-tls:8445",
            False,
        ),  # trusted CA, certificate for another name
        ("expired", "https://soccollab-tls:8444", False),  # trusted CA, expired in 2020
        ("tls_to_plain_port", "https://soccollab-backend:8000", False),  # not a TLS endpoint
    ],
)
def test_tls_verification_failures_never_deliver_and_never_fall_back_to_http(
    lab: Lab, host: Target, case: str, url: str, decoy_ca: bool
) -> None:
    if decoy_ca:
        install_decoy_ca(host)
    rot, prefix, _users, key = attempt(lab, host, url)
    code = host.exit_code(timeout=90)
    status = host.status()
    log = host.run_log()
    observe(
        f"tls.{case}",
        {
            "exit": code,
            "halt_reason": status.get("halt_reason"),
            "state": status.get("state"),
            "failures": status["counters"]["delivery_failures"],
        },
    )
    assert code == 5, log[-600:]  # permanent halt: uncertain failures are retried, then stop
    assert status["state"] == "halted"
    assert status["counters"]["events_sent"] == 0
    assert status["counters"]["delivery_failures"], "the failure must be counted"
    assert rot.stored(prefix) == []  # nothing reached the backend: no insecure fallback
    assert "http://" not in log
    assert key not in log
    shown = host.collector_command("status", "--state-dir", STATE_DIR)
    assert shown.returncode == 5
    assert key not in shown.stdout + shown.stderr


def test_plain_http_to_a_non_loopback_host_is_a_configuration_error(lab: Lab, host: Target) -> None:
    host.configure_collector(lab.new_ingest_key(), url="http://soccollab-backend:8000")
    checked = host.collector_command(
        "check-config", "--config", "/etc/soc-collector/collector.toml"
    )
    assert checked.returncode == 2
    assert "http" in (checked.stdout + checked.stderr).lower()
    host.start_collector_expect_failure()
    assert host.exit_code(timeout=30) == 2
    assert "Traceback" not in host.run_log()


def test_control_the_valid_chain_and_name_deliver(lab: Lab, host: Target) -> None:
    rot, prefix, users, _ = attempt(lab, host, TLS_URL)
    rot.assert_exactly(prefix, users)
    wait_delivered(host, at_least=1)
    assert host.status()["state"] == "running"


def test_real_ipv6_capture_end_to_end(lab: Lab, host: Target) -> None:
    host.configure_collector(lab.new_ingest_key(), from_start=False)
    host.wipe_collector_state()
    host.start_collector()
    v6_attacker, v6_target = host.ip6(ATTACKER), host.ip6()
    assert v6_attacker.startswith("fd00:")
    assert v6_target.startswith("fd00:")
    user = host.add_user("v6" + secrets.token_hex(3))
    bad = host.ssh(user.name, "wrong", host=v6_target, family="6")
    good = host.ssh(user.name, user.password, "id", host=v6_target, family="6")
    assert (bad["exit"], good["exit"]) == (255, 0)
    wait_delivered(host, at_least=2)
    real = [x for x in host.log_lines() if user.name in x and v6_attacker in x]
    assert real, "the real log names the IPv6 client"
    ok = wait_until(lambda: len(lab.events(source_ip=v6_attacker)) >= 2, 30)
    events = [e for e in lab.events(source_ip=v6_attacker) if user.name in e["description"]]
    assert ok
    assert {(e["action"], e["outcome"]) for e in events} == {
        ("ssh_login", "failure"),
        ("ssh_login", "success"),
    }
    for e in events:
        assert e["source_ip"] == v6_attacker  # canonical, filterable through the real API
        assert v6_attacker in e["description"]
    observe("ipv6", {"attacker": v6_attacker, "events": len(events)})


def test_ipv4_mapped_ipv6_is_what_real_sshd_never_logs(lab: Lab, host: Target) -> None:
    """Connecting to ::ffff:a.b.c.d reaches sshd's IPv4 listener (it listens v6-only on ::), so
    sshd logs the plain IPv4 client address. A genuine '::ffff:' log line cannot be produced from
    stock OpenSSH here; the mapped-address handling remains verified by unit tests only."""
    mapped = f"::ffff:{host.ip()}"
    user = host.add_user("m" + secrets.token_hex(3))
    result: dict[str, Any] = host.ssh(user.name, "wrong", host=mapped, family="6")
    assert result["exit"] == 255
    lines = [x for x in host.log_lines() if user.name in x and "Failed password" in x]
    assert lines
    assert "::ffff:" not in lines[-1]
    assert host.ip(ATTACKER) in lines[-1]
    observe("ipv4_mapped", {"logged_as": host.ip(ATTACKER), "mapped_in_log": False})
