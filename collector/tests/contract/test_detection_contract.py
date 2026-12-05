"""Collector events through the backend's real normaliser and EVERY registered detection rule."""

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from soc_collector.mapping import EventMapper, LineOrigin, Mapped
from soc_collector.parsers import LineParser, Parsed
from tests.helpers import HOST_IP, map_fixture, settings

GEN = "c" * 32
T0 = datetime(2026, 12, 3, 19, 0, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 3, 20, 0, 0, tzinfo=UTC)
AUTH_RULES = {"auth.repeated_failed_login", "auth.brute_force", "auth.success_after_failures"}


def iso(seconds: int) -> str:
    return (T0 + timedelta(seconds=seconds)).isoformat()


def pipeline(lines: Iterable[str], **overrides: Any) -> list[dict[str, Any]]:
    """Real parser + real mapper, exactly as the collector will run them."""
    parser = LineParser(UTC, clock=lambda: NOW)
    mapper = EventMapper(settings(**overrides))
    events: list[dict[str, Any]] = []
    offset = 0
    for line in lines:
        result = parser.parse(line)
        if isinstance(result, Parsed):
            mapped = mapper.map(result.record, line=line, origin=LineOrigin(GEN, offset))
            if isinstance(mapped, Mapped):
                events.append(mapped.event)
        offset += len(line.encode()) + 1
    return events


STORED_FIELDS = (
    "category", "action", "outcome", "severity", "source_ip", "destination_ip", "source_app", "metadata",
)  # fmt: skip


def stored_documents(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The shape the backend persists (and the rules read back) for each ingested event."""
    return [
        {
            "_id": f"event-{i}",
            "timestamp": datetime.fromisoformat(e["timestamp"]),
            **{k: e.get(k) for k in STORED_FIELDS},
        }
        for i, e in enumerate(events)
    ]


def detect(backend: Any, events: list[dict[str, Any]]) -> dict[str, list[Any]]:
    """What the backend would raise for these stored events, rule by rule (default parameters)."""
    normalized, skipped = backend.normalization.normalize_events(stored_documents(events))
    assert skipped == 0, "the backend normaliser rejected a collector event"
    found: dict[str, list[Any]] = {}
    for rule in backend.rules.ALL_RULES:
        scoped = [e for e in normalized if rule.categories is None or e.category in rule.categories]
        detections = rule.evaluate(scoped, rule.default_params(), NOW)
        if detections:
            found[rule.key] = detections
    return found


def failed_ssh(count: int, ip: str, *, start: int = 0, user: str = "root") -> list[str]:
    return [
        f"{iso(start + i * 2)} host sshd[{100 + i}]: Failed password for {user} from {ip} port {40000 + i} ssh2"
        for i in range(count)
    ]


# --- remote authentication failures reach the authentication rules ---------------------------


def test_remote_ssh_failures_trigger_the_authentication_rules(backend: Any) -> None:
    attacker = "203.0.113.50"
    lines = [
        *failed_ssh(25, attacker),
        f"{iso(60)} host sshd[200]: Accepted password for root from {attacker} port 41000 ssh2",
    ]
    found = detect(backend, pipeline(lines))
    assert set(found) >= AUTH_RULES
    for key in AUTH_RULES:
        assert all(d.ips == (attacker,) for d in found[key])
    assert max(d.count for d in found["auth.brute_force"]) >= 20


def test_authentic_capture_is_detected_with_the_real_client_ip_only(backend: Any) -> None:
    events, _ = map_fixture("auth_iso.log", EventMapper(settings()))
    found = detect(backend, events)
    repeated = found["auth.repeated_failed_login"]
    assert [(d.ips, d.count) for d in repeated] == [(("192.0.2.10",), 7)]
    every_ip = {ip for detections in found.values() for d in detections for ip in d.ips}
    assert "203.0.113.9" not in every_ip  # the address claimed inside a forged username
    assert every_ip <= {"192.0.2.10", "2001:db8::4", HOST_IP}


def test_remote_pam_failures_enter_authentication_detection(backend: Any) -> None:
    pam = (
        "{ts} host vsftpd[{pid}]: pam_unix(vsftpd:auth): authentication failure; "
        "logname= uid=0 euid=0 tty=ftp ruser= rhost=198.51.100.4  user=bob"
    )
    lines = [pam.format(ts=iso(i * 3), pid=300 + i) for i in range(8)]
    events = pipeline(lines)
    assert {(e["category"], e["outcome"]) for e in events} == {("authentication", "failure")}
    found = detect(backend, events)
    assert [d.ips for d in found["auth.repeated_failed_login"]] == [("198.51.100.4",)]
    assert found["auth.repeated_failed_login"][0].users == ("bob",)


# --- local events never reach them -----------------------------------------------------------


def local_noise(count: int) -> list[str]:
    sudo_fail = "{ts} host sudo: bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"
    sudo_pw = "{ts} host sudo: alice : 3 incorrect password attempts ; PWD=/ ; USER=root ; COMMAND=/bin/ls"
    su_fail = "{ts} host su[9]: FAILED SU (to root) bob on pts/1"
    pam = (
        "{ts} host login[7]: pam_unix(login:auth): authentication failure; "
        "logname= uid=0 euid=0 tty=/dev/tty1 ruser= rhost=  user=alice"
    )
    return [
        template.format(ts=iso(i % 50))
        for i in range(count)
        for template in (sudo_fail, sudo_pw, su_fail, pam)
    ]


def test_local_sudo_su_and_pam_failures_never_enter_any_authentication_rule(backend: Any) -> None:
    events = pipeline(local_noise(40))  # 160 local failures inside one minute
    assert len(events) == 160
    assert {e["category"] for e in events} == {"process"}
    assert {e["source_ip"] for e in events} == {HOST_IP}
    assert detect(backend, events) == {}  # every registered rule, including the volume rules
    normalized, _ = backend.normalization.normalize_events(stored_documents(events))
    assert not any(n.is_failed_auth or n.is_successful_auth or n.is_denied for n in normalized)


def test_local_events_do_not_hide_inside_the_remote_attackers_ip(backend: Any) -> None:
    attacker = "203.0.113.50"
    events = pipeline([*failed_ssh(6, attacker), *local_noise(10)])
    found = detect(backend, events)
    assert {ip for d in found["auth.repeated_failed_login"] for ip in d.ips} == {attacker}
    assert found["auth.repeated_failed_login"][0].count == 6  # local failures were not added


def test_without_a_host_ip_local_events_cannot_be_published_at_all(backend: Any) -> None:
    assert pipeline(local_noise(5), host_ip=None) == []


def test_documented_limit_a_very_large_local_burst_can_only_reach_the_generic_volume_rule(
    backend: Any,
) -> None:
    """`events.high_volume` counts every category per source IP (default: 300 events/60 s), so
    an extreme burst of local events attributed to host_ip can raise it. It is the only rule
    that can; no authentication rule ever sees them."""
    sudo = "{ts} host sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/true"
    events = pipeline([sudo.format(ts=iso(i // 8)) for i in range(400)])
    assert set(detect(backend, events)) == {"events.high_volume"}
