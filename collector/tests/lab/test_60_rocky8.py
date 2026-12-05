"""7.5 An older OpenSSH generation: Rocky Linux 8 (OpenSSH 8.0), same scenario, same accounting."""

import re
from collections.abc import Iterator

import pytest

from tests.lab.labkit.env import Lab
from tests.lab.labkit.target import Target
from tests.lab.scenario import (
    Ledger,
    counter_total,
    expected_tally,
    observe,
    run_activity,
    wait_delivered,
)


@pytest.fixture(scope="module")
def ledger(lab: Lab, rocky8: Target) -> Iterator[Ledger]:
    led = run_activity(lab, rocky8)
    led.api_key = lab.new_ingest_key()
    rocky8.configure_collector(led.api_key)
    rocky8.sh("setfacl -m u:soc-collector:r /var/log/secure")
    led.log_lines = rocky8.log_lines()
    rocky8.start_collector()
    wait_delivered(rocky8, at_least=sum(expected_tally(with_su=False).values()))
    led.counters = rocky8.status()["counters"]
    led.events = lab.events()
    yield led
    if rocky8.alive():
        rocky8.signal("TERM")
        rocky8.exit_code()


def test_the_older_openssh_is_really_what_ran(rocky8: Target) -> None:
    version = rocky8.sh("ssh -V 2>&1").stdout
    observe("rocky8.openssh", version.strip())
    match = re.search(r"OpenSSH_(\d+)\.(\d+)", version)
    assert match is not None
    assert (int(match.group(1)), int(match.group(2))) < (9, 8)  # before sshd-session and penalties


def test_every_real_line_is_accounted_for_and_nothing_failed_to_parse(ledger: Ledger) -> None:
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


def test_events_match_the_real_activity_with_the_classic_sshd_process_name(ledger: Ledger) -> None:
    assert ledger.tally() == expected_tally(with_su=False)
    programs = {e["metadata"]["program"] for e in ledger.mine if e["source_app"] == "sshd"}
    assert programs == {"sshd"}  # no sshd-session before OpenSSH 9.8
    for e in ledger.mine:
        if e["source_app"] == "sshd":
            assert e["source_ip"] == ledger.attacker_ip
