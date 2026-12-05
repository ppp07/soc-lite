"""7.2 Rocky Linux 9: /var/log/secure, legacy timestamps, sshd-session, root-only logs read by a
dedicated non-root user, and what real logrotate does to the access grant."""

import json
import re
import secrets
import time
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any

import pytest

from tests.lab.labkit.env import BACKEND, Lab
from tests.lab.labkit.target import STATE_DIR, Target
from tests.lab.scenario import (
    BURST,
    Ledger,
    counter_total,
    expected_tally,
    run_activity,
    wait_delivered,
)

LEGACY = re.compile(r"^(\w{3}) +(\d{1,2}) (\d\d):(\d\d):(\d\d) ")


def legacy_time(line: str, year: int) -> datetime | None:
    match = LEGACY.match(line)
    if match is None:
        return None
    month, day, hh, mm, ss = match.groups()
    parsed = datetime.strptime(f"{year} {month} {day} {hh}:{mm}:{ss}", "%Y %b %d %H:%M:%S")
    return parsed.replace(tzinfo=UTC)


@pytest.fixture(scope="module")
def penalties(rocky: Target) -> dict[str, Any]:
    """The default OpenSSH 9.8+ behaviour: a concurrent burst is throttled by sshd itself."""
    tag = secrets.token_hex(3)
    user = rocky.add_user(f"pen{tag}")
    with ThreadPoolExecutor(max_workers=4) as pool:
        attempts = list(pool.map(lambda i: rocky.ssh(user.name, f"bad-{i}"), range(12)))
    time.sleep(1)
    lines = rocky.log_lines()
    return {
        "user": user.name,
        "tag": tag,
        "exits": [a["exit"] for a in attempts],
        "failed": [x for x in lines if f"Failed password for {user.name}" in x],
        "dropped": [x for x in lines if "drop connection" in x and "penalty" in x],
        "penalised": [x for x in lines if "srclimit_penalise" in x],
    }


@pytest.fixture(scope="module")
def ledger(lab: Lab, rocky: Target, penalties: dict[str, Any]) -> Iterator[Ledger]:
    rocky.ssh_penalties(False)  # lab accommodation for the standard scenario (see the report)
    led = run_activity(lab, rocky)
    led.results["penalties"] = penalties
    led.api_key = lab.new_ingest_key()
    rocky.configure_collector(led.api_key)
    # Root-only log, no grant yet: what does the non-root collector do?
    check = rocky.collector_command("check-config", "--config", "/etc/soc-collector/collector.toml", "--check-sources")  # fmt: skip
    led.results["no_access_check"] = {"rc": check.returncode, "out": check.stdout + check.stderr}
    rocky.start_collector_expect_failure()
    led.results["no_access_run"] = {"rc": rocky.exit_code(), "log": rocky.run_log()}
    rocky.sh("setfacl -m u:soc-collector:r /var/log/secure")
    led.log_lines = rocky.log_lines()
    rocky.start_collector()
    wait_delivered(rocky, at_least=sum(expected_tally(with_su=False).values()))
    led.counters = rocky.status()["counters"]
    led.events = lab.events()
    yield led
    if rocky.alive():
        rocky.signal("TERM")
        rocky.exit_code()


def test_default_openssh_penalties_throttle_a_burst_and_the_collector_reports_only_what_sshd_logged(
    lab: Lab, ledger: Ledger, penalties: dict[str, Any]
) -> None:
    """Real, version-specific behaviour: OpenSSH 9.8+ drops later connections from a source that
    keeps failing. sshd logs 'drop connection ... penalty' (no username, no 'Failed password'), so
    SOC-Lite legitimately sees fewer failures than the attacker attempted."""
    assert penalties["dropped"], "sshd should have throttled the burst"
    assert penalties["penalised"]
    assert 1 <= len(penalties["failed"]) < 12
    stored = [e for e in ledger.events if penalties["user"] in e["description"]]
    failures = [e for e in stored if (e["action"], e["outcome"]) == ("ssh_login", "failure")]
    assert len(failures) == len(penalties["failed"])  # one event per logged failure, no more
    assert ledger.counters["parse_failures"] == {}  # the new line shapes were ignored, not fatal


def test_a_root_only_log_is_reported_clearly_and_never_crashes(ledger: Ledger) -> None:
    check = ledger.results["no_access_check"]
    assert check["rc"] != 0
    assert "/var/log/secure" in check["out"]
    assert "Traceback" not in check["out"]
    run = ledger.results["no_access_run"]
    assert run["rc"] == 3  # startup failure, not a crash (70) and not a halt (5)
    assert "Traceback" not in run["log"]
    for text in (check["out"], run["log"]):
        assert ledger.api_key not in text


def test_the_collector_runs_as_a_dedicated_non_root_user(rocky: Target) -> None:
    pid = rocky.collector_pid()
    assert pid is not None
    owner = rocky.sh(f"ps -o uid= -p {pid}").stdout.strip()
    assert owner == "2000"
    state = rocky.sh(f"stat -c '%a %U' {STATE_DIR}").stdout.strip()
    assert state == "700 soc-collector"
    assert rocky.sh(f"stat -c '%a' {STATE_DIR}/delivery_status.json").stdout.strip() == "600"
    assert rocky.sh("test -w /var/log/secure", user="soc-collector", check=False).returncode != 0
    assert rocky.sh("test -r /var/log/secure", user="soc-collector", check=False).returncode == 0


def test_known_gap_su_is_invisible_on_rhel_because_util_linux_logs_only_pam_lines(
    ledger: Ledger,
) -> None:
    """util-linux su (RHEL) writes no '(to X) Y on tty' and no 'FAILED SU' line, only PAM lines.
    The collector reads su from the Debian-style lines and suppresses the PAM failure as their
    duplicate, so a real su success and a real su failure produce no event. Documented, not
    papered over: see docs/day12-collector-lab.md."""
    name = next(iter(ledger.users))
    pam_success = [x for x in ledger.log_lines if "pam_unix(su-l:session): session opened" in x]
    pam_failure = [
        x for x in ledger.log_lines if "pam_unix(su-l:auth): authentication failure" in x
    ]
    assert pam_success, "the real su success is in /var/log/secure"
    assert pam_failure, "the real su failure is in /var/log/secure"
    assert not [x for x in ledger.log_lines if "FAILED SU" in x or "(to " in x]
    assert [
        e for e in ledger.events if e["action"] == "su" and ledger.tag in e["description"]
    ] == []
    assert ledger.counters["lines_suppressed"]["pam_su_duplicate"] >= 1
    assert name


def test_every_real_log_line_is_accounted_for(ledger: Ledger) -> None:
    c = ledger.counters
    assert c["lines_read"] == len(ledger.log_lines)
    accounted = (
        counter_total(c["records_parsed"])
        + counter_total(c["lines_suppressed"])
        + c["lines_ignored"]
        + counter_total(c["parse_failures"])
    )
    assert accounted == c["lines_read"]
    assert c["parse_failures"] == {}
    assert c["events_rejected"] == 0


def test_real_rhel_events_match_the_real_activity(ledger: Ledger) -> None:
    assert ledger.tally() == expected_tally(with_su=False)
    for e in ledger.mine:
        assert e["metadata"]["host"] == "rocky"
        if e["source_app"] == "sshd":
            assert e["source_ip"] == ledger.attacker_ip
            assert e["metadata"]["program"] in ("sshd", "sshd-session")
    programs = Counter(e["metadata"]["program"] for e in ledger.mine if e["source_app"] == "sshd")
    assert "sshd-session" in programs  # OpenSSH 9.8+: the process that actually writes the line


def test_legacy_timestamps_are_interpreted_in_the_configured_zone(lab: Lab, ledger: Ledger) -> None:
    year = datetime.now(UTC).year
    real = {re.sub(r"\bPWD=.*? ; USER=", "PWD=*** ; USER=", x) for x in ledger.log_lines}
    first: dict[tuple[str, str], dict[str, Any]] = {}
    for e in ledger.mine:
        first.setdefault((e["action"], e["outcome"]), e)
    for e in first.values():
        raw = lab.event_detail(e["id"])["raw"]
        assert raw in real, raw
        written = legacy_time(raw, year)
        assert written is not None
        stored = datetime.fromisoformat(e["timestamp"])
        assert abs((stored - written).total_seconds()) < 1.0, (raw, e["timestamp"])


def test_detection_works_on_rhel_sourced_events(lab: Lab, ledger: Ledger) -> None:
    out = lab.exec(BACKEND, ["python", "-m", "app.cli", "detect"]).stdout
    assert json.loads(out.strip().splitlines()[-1]) is not None
    alerts = lab.api("GET", "/alerts?limit=200").json()["items"]
    mine = {a["rule_key"] for a in alerts if ledger.attacker_ip in a["entities"]["ips"]}
    assert BURST >= 20
    assert {"auth.brute_force", "auth.repeated_failed_login"} <= mine


def test_real_logrotate_keeps_the_named_acl_and_collection_continues(
    lab: Lab, rocky: Target, ledger: Ledger
) -> None:
    """The hypothesis was that logrotate's recreated file loses a named ACL. On RHEL's logrotate
    (built with ACL support, plain ``create``) it does not: the grant is copied to the new file."""
    inode = rocky.sh("stat -c %i /var/log/secure").stdout.strip()
    sent = rocky.status()["counters"]["events_sent"]
    rocky.sh("logrotate -f /etc/logrotate.conf")
    assert rocky.sh("stat -c %i /var/log/secure").stdout.strip() != inode  # a new file
    acl = rocky.sh("getfacl -p /var/log/secure").stdout
    assert "user:soc-collector:r--" in acl
    assert rocky.sh("test -r /var/log/secure", user="soc-collector", check=False).returncode == 0
    assert rocky.sh("ls /var/log | grep -c '^secure-'").stdout.strip() == "1"  # the rotated copy
    rocky.ssh(f"carol{ledger.tag}", "after-rotation")  # a real failed login into the NEW file
    wait_delivered(rocky, at_least=sent + 1)
    status = rocky.status()
    assert status["counters"]["events_sent"] == sent + 1
    assert status["counters"]["rotation_gaps"] == 0
    assert status["source_problems"] == []


def test_pam_faillock_lockout_is_logged_in_a_format_the_collector_tolerates(
    lab: Lab, rocky: Target, ledger: Ledger
) -> None:
    """Real pam_faillock (not in the stock container; enabled with the standard RHEL lines).

    Once locked, even the correct password is refused. The collector must not crash or invent
    events: every logged 'Failed password' is one failure event, the accepted-login count stays
    zero, and the lockout notices themselves (pam_faillock lines) are tolerated and ignored.
    """
    rocky.enable_faillock(deny=3, unlock_time=300)
    try:
        assert "pam_faillock.so authfail" in rocky.sh("cat /etc/pam.d/password-auth").stdout
        user = rocky.add_user(f"lock{ledger.tag}")
        sent = rocky.status()["counters"]["events_sent"]
        for i in range(5):
            assert rocky.ssh(user.name, f"bad-{i}")["exit"] == 255
        correct = rocky.ssh(user.name, user.password, "id")
        assert correct["exit"] == 255  # the account is locked: the right password is refused
        lines = rocky.log_lines()
        lock_lines = [x for x in lines if "pam_faillock" in x and user.name in x]
        failed = [x for x in lines if f"Failed password for {user.name}" in x]
        assert lock_lines, "the real lockout notice is in the log"
        assert not [x for x in lines if f"Accepted password for {user.name}" in x]
        assert failed
        wait_delivered(rocky, at_least=sent + len(failed))
        mine = [e for e in lab.events() if user.name in e["description"]]
        assert Counter((e["action"], e["outcome"]) for e in mine) == {
            ("ssh_login", "failure"): len(failed)
        }
        counters = rocky.status()["counters"]
        assert counters["parse_failures"] == {}
        assert rocky.alive()
    finally:
        rocky.disable_faillock()
