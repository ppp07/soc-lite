"""7.1 Ubuntu 24.04: real sshd/sudo/su/PAM activity, through the collector, over verified TLS,
into the real backend, read back through the real API."""

import json
import re
import time
from collections.abc import Iterator
from datetime import datetime
from typing import Any

import pytest

from tests.lab.labkit.env import BACKEND, Lab
from tests.lab.labkit.target import STATE_DIR, Target
from tests.lab.scenario import (
    BURST,
    Ledger,
    counter_total,
    expected_tally,
    log_time,
    run_activity,
    wait_delivered,
)


@pytest.fixture(scope="module")
def ledger(lab: Lab, ubuntu: Target) -> Iterator[Ledger]:
    led = run_activity(lab, ubuntu)
    led.api_key = lab.new_ingest_key()
    ubuntu.configure_collector(led.api_key)
    led.log_lines = ubuntu.log_lines()
    ubuntu.start_collector()
    wait_delivered(ubuntu, at_least=sum(expected_tally().values()))
    led.counters = ubuntu.status()["counters"]
    led.events = lab.events()
    yield led
    if ubuntu.alive():
        ubuntu.signal("TERM")
        ubuntu.exit_code()


def test_the_activity_was_genuine(ledger: Ledger) -> None:
    r = ledger.results
    assert all(code == 255 for code in r["burst"]["exits"])  # ssh: permission denied
    assert r["fail_pw"]["exit"] == 255
    assert r["invalid"]["exit"] == 255
    assert r["ok_pw"]["exit"] == 0
    assert r["ok_key"]["exit"] == 0
    assert "uid=0(root)" in r["sudo_ok"]["tail"]
    assert r["sudo_bad"]["exit"] == 1
    assert "uid=" in r["su_ok"]["tail"]
    assert r["su_bad"]["exit"] == 1
    for result in r.values():
        assert "bad-" not in str(result.get("tail", ""))  # typed secrets are masked in output


def test_every_real_log_line_is_accounted_for(ledger: Ledger) -> None:
    """lines read = parsed + suppressed + ignored + failed: nothing falls through unnoticed."""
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


def test_real_events_match_the_real_activity(ledger: Ledger) -> None:
    assert ledger.tally() == expected_tally()
    for e in ledger.mine:
        assert e["category"] in ("authentication", "process")
        if e["source_app"] == "sshd":
            assert e["source_ip"] == ledger.attacker_ip
            assert e["destination_ip"] == ledger.target_ip
        else:  # local activity is attributed to the configured host_ip
            assert e["source_ip"] == ledger.target_ip
        assert e["metadata"]["host"] == "ubuntu"


def test_nothing_the_backend_stores_is_unaccounted_for(ledger: Ledger) -> None:
    sent = ledger.counters["events_sent"] + ledger.counters["events_duplicate"]
    assert len([e for e in ledger.events if e["metadata"].get("host") == "ubuntu"]) == sent


def test_raw_is_the_exact_real_log_line_and_the_timestamp_matches(lab: Lab, ledger: Ledger) -> None:
    """One event per distinct (action, outcome): its raw line is a line of the real log, and the
    stored timestamp is that line's own time (to the millisecond MongoDB keeps)."""
    # The one documented difference: the collector never ships sudo's working directory.
    real = {re.sub(r"\bPWD=.*? ; USER=", "PWD=*** ; USER=", line) for line in ledger.log_lines}
    first_of_each: dict[tuple[str, str], dict[str, Any]] = {}
    for e in ledger.mine:
        first_of_each.setdefault((e["action"], e["outcome"]), e)
    assert set(first_of_each) == set(expected_tally())
    for e in first_of_each.values():
        raw = lab.event_detail(e["id"])["raw"]
        assert raw in real, f"raw is not a line from the real log: {raw!r}"
        if e["action"] == "sudo_command":
            assert "PWD=*** ; USER=" in raw
        written = log_time(raw)
        assert written is not None
        stored = datetime.fromisoformat(e["timestamp"])
        assert abs((stored - written).total_seconds()) < 0.002


def test_detection_raises_the_expected_alerts(lab: Lab, ledger: Ledger) -> None:
    out = lab.exec(BACKEND, ["python", "-m", "app.cli", "detect"]).stdout
    assert json.loads(out.strip().splitlines()[-1]) is not None
    alerts = lab.api("GET", "/alerts?limit=100").json()["items"]
    mine = [a for a in alerts if ledger.attacker_ip in a["entities"]["ips"]]
    keys = {a["rule_key"] for a in mine}
    assert BURST >= 20
    assert "auth.brute_force" in keys
    assert "auth.repeated_failed_login" in keys
    assert "auth.success_after_failures" in keys  # the successful login that followed the burst
    brute = next(a for a in mine if a["rule_key"] == "auth.brute_force")
    assert brute["count"] >= BURST
    assert len(brute["evidence_event_ids"]) >= 1


def stored(lab: Lab) -> int:
    return len([e for e in lab.events() if e["metadata"].get("host") == "ubuntu"])


def test_graceful_restart_resumes_from_the_checkpoint_and_sends_nothing_twice(
    lab: Lab, ubuntu: Target, ledger: Ledger
) -> None:
    before = stored(lab)
    ubuntu.signal("TERM")
    assert ubuntu.exit_code() == 0
    assert ubuntu.status()["process"]["lifecycle"] == "stopped"
    ubuntu.start_collector()
    time.sleep(3)
    c = ubuntu.status()["counters"]
    assert (c["events_sent"], c["events_duplicate"], c["lines_read"]) == (0, 0, 0)
    assert stored(lab) == before


def test_sigkill_after_confirmation_resends_identical_events_and_the_backend_deduplicates(
    lab: Lab, ubuntu: Target, ledger: Ledger
) -> None:
    """A real crash in the window between "server confirmed" and "checkpoint committed".

    The checkpoint written before the batch is restored after the SIGKILL, which is exactly the
    on-disk state such a crash leaves. The same fingerprints go to the real backend over TLS and
    the real unique index absorbs them: at-least-once on the wire, one stored copy each.
    """
    ubuntu.signal("TERM")
    assert ubuntu.exit_code() == 0
    saved = "/tmp/state-before-batch.tar"  # noqa: S108 - inside the container
    ubuntu.sh(f"tar -C {STATE_DIR} --exclude=./lock -cf {saved} .", user="soc-collector")
    user = next(iter(ledger.users))
    for i in range(5):
        ubuntu.ssh(user, f"crash-{i}")
    ubuntu.start_collector()
    wait_delivered(ubuntu, at_least=5)
    accepted = stored(lab)
    ubuntu.signal("KILL")
    assert ubuntu.exit_code() == 137
    ubuntu.sh(f"tar -C {STATE_DIR} -xf {saved}", user="soc-collector")
    ubuntu.start_collector()
    wait_delivered(ubuntu, at_least=5)
    c = ubuntu.status()["counters"]
    assert c["events_duplicate"] == 5
    assert c["events_sent"] == 0
    assert stored(lab) == accepted


def test_known_gap_an_aborted_sudo_password_prompt_leaves_no_event(
    lab: Lab, ubuntu: Target, ledger: Ledger
) -> None:
    """A real sudo interrupted after one wrong password logs only a PAM line. The collector
    suppresses that PAM line because it expects sudo's "N incorrect password attempts" summary,
    which never comes. Real behaviour the synthetic parser tests could not show; documented as a
    limitation: the failure is in the log but not in SOC-Lite."""
    dave = ubuntu.add_user(f"dave{ledger.tag}", sudo=True)
    result = ubuntu.sudo(dave.name, ["wrong-once"], "id")
    assert result["timed_out"] is True  # sudo waited for a second password; none was typed
    real = [x for x in ubuntu.log_lines() if f"user={dave.name}" in x and "sudo:auth" in x]
    assert len(real) == 1, "the real failed authentication is in the log"
    time.sleep(3)  # long enough for the collector to have read and delivered it
    wait_delivered(ubuntu, at_least=1)
    about_dave = [e for e in lab.events() if dave.name in e["description"]]
    assert about_dave == []  # lost: documented gap, see docs/day12-collector-lab.md
