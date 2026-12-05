"""Shared scenario code: the same real authentication activity on every distribution."""

import json
import re
import secrets
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from tests.lab.labkit.env import ATTACKER, Lab
from tests.lab.labkit.target import Target, wait_until

BURST = 24  # failed SSH password logins from one source: enough for auth.brute_force (>= 20)


@dataclass
class Ledger:
    """Everything one scenario did, and what the collector reported afterwards."""

    tag: str
    attacker_ip: str
    target_ip: str
    api_key: str
    users: dict[str, str]  # name -> password
    results: dict[str, dict[str, Any]] = field(default_factory=dict)
    log_lines: list[str] = field(default_factory=list)
    counters: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)

    @property
    def mine(self) -> list[dict[str, Any]]:
        """Events produced by this scenario (identified by the scenario's unique user names)."""
        return [e for e in self.events if self.tag in e["description"] or self.tag in str(e["metadata"])]  # fmt: skip

    def tally(self) -> Counter[tuple[str, str]]:
        return Counter((e["action"], e["outcome"]) for e in self.mine)


def counter_total(value: Any) -> int:
    return sum(value.values()) if isinstance(value, dict) else int(value)


def delivered(target: Target, *, at_least: int = 1) -> bool:
    """True once the collector reports nothing pending and at least ``at_least`` events confirmed."""
    status = target.status()
    counters = status.get("counters", {})
    gauges = status.get("gauges", {})
    confirmed = int(counters.get("events_sent", 0)) + int(counters.get("events_duplicate", 0))
    return (
        confirmed >= at_least
        and int(gauges.get("pending_events", 1)) == 0
        and int(gauges.get("in_flight_lines", 1)) == 0
        and status.get("state") == "running"
    )


def run_activity(lab: Lab, target: Target, *, include_burst: bool = True) -> Ledger:
    """Generate genuine SSH, sudo, su and PAM activity against ``target`` from the attacker."""
    tag = secrets.token_hex(3)
    alice = target.add_user(f"alice{tag}", sudo=True)
    carol = target.add_user(f"carol{tag}")
    target.ssh_key_setup(alice.name)
    ledger = Ledger(
        tag=tag,
        attacker_ip=target.ip(ATTACKER),
        target_ip=target.ip(),
        api_key="",
        users={alice.name: alice.password, carol.name: carol.password},
    )
    r = ledger.results
    if include_burst:
        with ThreadPoolExecutor(max_workers=4) as pool:
            attempts = list(pool.map(lambda i: target.ssh(alice.name, f"bad-{i}"), range(BURST)))
        r["burst"] = {"exits": [a["exit"] for a in attempts]}
    r["fail_pw"] = target.ssh(alice.name, "wrong-password")
    r["invalid"] = target.ssh(f"nosuch{tag}", "whatever")
    r["ok_pw"] = target.ssh(alice.name, alice.password, "id")
    r["ok_key"] = target.ssh_key(alice.name, "id")
    r["sudo_ok"] = target.sudo(alice.name, [alice.password], "id")
    r["sudo_bad"] = target.sudo(alice.name, ["x1", "x2", "x3"], "id")
    r["su_ok"] = target.su(carol.name, alice.name, alice.password)
    r["su_bad"] = target.su(carol.name, alice.name, "not-the-password")
    target.tcp_probe()
    # The collector is judged against what REALLY happened, so first prove the generator did it:
    # a flaky generator must fail here, by name, not look like a collector loss later.
    assert r["ok_pw"]["exit"] == 0, f"ssh password login did not succeed: {r['ok_pw']}"
    assert r["ok_key"]["exit"] == 0, f"ssh key login did not succeed: {r['ok_key']}"
    assert "uid=0" in r["sudo_ok"]["tail"], f"sudo did not succeed: {r['sudo_ok']}"
    assert "uid=0" not in r["sudo_bad"]["tail"], (
        f"sudo with bad passwords succeeded: {r['sudo_bad']}"
    )
    return ledger


def expected_tally(*, with_su: bool = True) -> Counter[tuple[str, str]]:
    """What the collector should report for ``run_activity`` (with_su=False on RHEL: see report)."""
    expected = Counter(
        {
            ("ssh_login", "failure"): BURST + 1 + 1,  # burst + wrong password + invalid user's
            ("ssh_invalid_user", "unknown"): 1,
            ("ssh_login", "success"): 2,
            ("sudo_command", "success"): 1,
            ("sudo_failure", "failure"): 1,
        }
    )
    if with_su:
        expected[("su", "success")] = 1
        expected[("su", "failure")] = 1
    return expected


_LEADING_TIME = re.compile(r"^(\S+) ")


def log_time(line: str) -> datetime | None:
    """The timestamp at the start of an RFC 3339 syslog line (Ubuntu 24.04), else None."""
    match = _LEADING_TIME.match(line)
    if match is None:
        return None
    try:
        return datetime.fromisoformat(match.group(1))
    except ValueError:
        return None


def wait_delivered(target: Target, at_least: int, timeout: float = 60.0) -> None:
    ok = wait_until(lambda: delivered(target, at_least=at_least), timeout)
    assert ok, f"not delivered: {target.status().get('counters')} :: {target.run_log()[-600:]}"


OBSERVATIONS = Path(__file__).parent / ".state" / "observations.json"


def observe(name: str, value: Any) -> None:
    """Record a measured fact from a real run (read later when writing the lab report)."""
    OBSERVATIONS.parent.mkdir(exist_ok=True)
    data = json.loads(OBSERVATIONS.read_text()) if OBSERVATIONS.exists() else {}
    data[name] = value
    OBSERVATIONS.write_text(json.dumps(data, indent=1, sort_keys=True, default=str))
