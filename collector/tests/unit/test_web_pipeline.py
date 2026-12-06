"""nginx sources through the real pipeline: every line accounted for, Day 12 delivery rules intact."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from soc_collector.config import WebConfig
from soc_collector.metrics import Counter
from soc_collector.parsers import WebAccessParser, WebErrorParser
from soc_collector.sender import FailureKind, TransportError
from tests.delivery_support import Harness, accept_then_lose

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
STAMP = "[05/Dec/2026:10:00:00 +0000]"


def access(request: str, status: int, ip: str = "203.0.113.9", agent: str = "curl") -> str:
    return f'{ip} - - {STAMP} "{request}" {status} 10 "-" "{agent}"'


def accounting(h: Harness) -> dict[str, int]:
    m = h.metrics
    return {
        "read": m.value(Counter.LINES_READ),
        "queued": m.value(Counter.EVENTS_QUEUED),
        "dropped": m.value(Counter.EVENTS_DROPPED),
        "ignored": m.value(Counter.LINES_IGNORED),
        "suppressed": m.value(Counter.LINES_SUPPRESSED),
        "failed": m.value(Counter.PARSE_FAILURES),
    }


def access_harness(tmp_path: Path, **kwargs: Any) -> Harness:
    return Harness(tmp_path, parser=WebAccessParser(clock=lambda: NOW), **kwargs)


def test_every_access_line_is_accounted_for_and_the_checkpoint_passes_them_all(
    tmp_path: Path,
) -> None:
    h = access_harness(tmp_path)
    lines = [
        access("GET /missing HTTP/1.1", 404),  # parsed, emitted
        access("GET / HTTP/1.1", 200),  # parsed, intentionally not emitted
        access("GET /boom HTTP/1.1", 500),  # parsed, emitted
        "this is not an access log line",  # malformed
        access("GET / HTTP/1.1", 200, ip="unix:"),  # malformed: non-IP client
        access("GET / HTTP/1.1", 700),  # malformed: bad status
        "",  # ignored (blank)
        access("-", 400),  # parsed, emitted, flagged malformed_request
        access("GET /ok HTTP/1.1", 302),  # parsed, intentionally not emitted
    ]
    h.rig.write_lines(*lines)
    h.run_until_idle()
    a = accounting(h)
    assert a["read"] == len(lines)
    assert (a["queued"], a["dropped"], a["failed"], a["ignored"]) == (3, 2, 3, 1)
    assert a["read"] == a["queued"] + a["dropped"] + a["ignored"] + a["suppressed"] + a["failed"]
    assert h.metrics.value(Counter.EVENTS_DROPPED, "below_emit_threshold") == 2
    assert h.metrics.value(Counter.PARSE_FAILURES, "malformed_message") == 1
    assert h.metrics.value(Counter.PARSE_FAILURES, "non_ip_source") == 1
    assert h.metrics.value(Counter.PARSE_FAILURES, "bad_status") == 1
    assert h.metrics.value(Counter.RECORDS_PARSED, "web_access") == 5
    assert len(h.server.stored) == 3
    assert h.checkpoint_offset() == h.line_end(len(lines), lines)  # nothing left behind


def test_only_unemitted_lines_still_advance_the_checkpoint(tmp_path: Path) -> None:
    h = access_harness(tmp_path)
    lines = [access("GET / HTTP/1.1", 200)] * 3
    h.rig.write_lines(*lines)
    h.run_until_idle()
    assert h.server.requests == []  # nothing to send
    assert h.checkpoint_offset() == h.line_end(3, lines)  # but they were handled


def test_emit_all_sends_everything(tmp_path: Path) -> None:
    h = access_harness(tmp_path, mapper_overrides={"web": WebConfig(emit="all")})
    h.rig.write_lines(access("GET / HTTP/1.1", 200), access("GET /x HTTP/1.1", 404))
    h.run_until_idle()
    assert len(h.server.stored) == 2


def test_identical_lines_get_distinct_fingerprints(tmp_path: Path) -> None:
    h = access_harness(tmp_path)
    h.rig.write_lines(*[access("GET /same HTTP/1.1", 404)] * 4)
    h.run_until_idle()
    assert len(h.server.stored) == 4


def test_lost_confirmation_resends_the_same_fingerprints(tmp_path: Path) -> None:
    h = access_harness(tmp_path)
    h.rig.write_lines(*[access(f"GET /{i} HTTP/1.1", 404) for i in range(5)])
    h.server.script = [accept_then_lose(TransportError(FailureKind.TIMEOUT))]
    h.pipeline.step()
    assert h.checkpoint_offset() == 0  # stored by the server, never confirmed to us
    h.restart()  # the process died: nothing in memory survives
    h.run_until_idle()
    assert len(h.server.stored) == 5
    assert h.metrics.value(Counter.EVENTS_DUPLICATE) == 5
    assert h.checkpoint_offset() > 0


def test_the_error_log_is_accounted_for_too(tmp_path: Path) -> None:
    parser = WebErrorParser(ZoneInfo("UTC"), clock=lambda: NOW)
    h = Harness(tmp_path, parser=parser)
    lines = [
        '2026/12/05 10:00:00 [error] 1#1: *1 open() "/x" failed (2: No such file or directory), '
        'client: 203.0.113.9, server: s, request: "GET /x HTTP/1.1"',  # emitted, web
        "2026/12/05 10:00:01 [warn] 1#1: conflicting server name",  # emitted, system (host_ip)
        "2026/12/05 10:00:02 [notice] 1#1: signal process started",  # below the level
        "2026/12/05 10:00:03 [info] 1#1: *2 client closed connection",  # below the level
        "nonsense",  # malformed
        "   ",  # ignored
    ]
    h.rig.write_lines(*lines)
    h.run_until_idle()
    a = accounting(h)
    assert (a["queued"], a["dropped"], a["failed"], a["ignored"]) == (2, 2, 1, 1)
    assert a["read"] == a["queued"] + a["dropped"] + a["ignored"] + a["suppressed"] + a["failed"]
    assert h.metrics.value(Counter.EVENTS_DROPPED, "below_error_level") == 2
    categories = sorted(e["category"] for e in h.server.stored.values())
    assert categories == ["system", "web"]
    assert h.checkpoint_offset() == h.line_end(len(lines), lines)


def test_error_lines_without_a_client_and_without_host_ip_are_counted_not_invented(
    tmp_path: Path,
) -> None:
    parser = WebErrorParser(ZoneInfo("UTC"), clock=lambda: NOW)
    h = Harness(tmp_path, parser=parser, host_ip=None)
    lines = ["2026/12/05 10:00:01 [warn] 1#1: conflicting server name"]
    h.rig.write_lines(*lines)
    h.run_until_idle()
    assert h.server.stored == {}
    assert h.metrics.value(Counter.EVENTS_DROPPED, "unpublishable_no_host_ip") == 1
    assert h.checkpoint_offset() == h.line_end(1, lines)


def test_a_full_config_runs_all_three_source_kinds_end_to_end(tmp_path: Path) -> None:
    """Real config -> build_pipeline -> real tailers/parsers/mapper -> fake server."""
    import threading

    from soc_collector.runner import build_pipeline
    from soc_collector.state import CheckpointStore
    from tests.delivery_support import FakeServer
    from tests.loopback import make_config

    logs = tmp_path / "logs"
    logs.mkdir()
    auth, acc, err = logs / "auth.log", logs / "access.log", logs / "error.log"
    auth.write_text(
        "2026-12-03T19:00:00+00:00 host sshd[5]: Failed password for root from 192.0.2.1 port 22 ssh2\n"
    )
    acc.write_text(
        access("POST /login HTTP/1.1", 401).replace(" - - [", " - bob [", 1) + "\n"
        + access("GET / HTTP/1.1", 200) + "\n"
    )  # fmt: skip
    err.write_text("2026/12/05 10:00:00 [error] 1#1: *1 x, client: 198.51.100.1, server: s\n")
    config = make_config(
        tmp_path,
        options={"from_start": True},
        web={"auth_paths": ["/login"]},
        sources=[
            {"path": str(auth), "timestamp_timezone": "UTC"},
            {"path": str(acc), "kind": "nginx_access"},
            {"path": str(err), "kind": "nginx_error", "timestamp_timezone": "UTC"},
        ],
    )
    server = FakeServer()
    store = CheckpointStore.open(Path(config.state_dir), [s.path for s in config.sources])
    built = build_pipeline(config, store, stop=threading.Event(), transport=server)
    try:
        for _ in range(20):
            if not built.pipeline.step().busy:
                break
    finally:
        for tailer in built.tailers:
            tailer.close()
        store.close()
    events = list(server.stored.values())
    assert sorted((e["source_app"], e["category"], e["action"]) for e in events) == [
        ("nginx", "authentication", "web_login"),
        ("nginx", "web", "nginx_error"),
        ("sshd", "authentication", "ssh_login"),
    ]
    login = next(e for e in events if e["action"] == "web_login")
    assert login["metadata"]["username"] == "bob"
    assert built.metrics.value(Counter.EVENTS_DROPPED, "below_emit_threshold") == 1


# ---------------------------------------------------------------- source registration visibility


def test_a_rejected_source_app_halts_with_an_instruction_naming_nginx_and_loses_nothing(
    tmp_path: Path,
) -> None:
    import json

    from tests.delivery_support import reply, result_body

    h = access_harness(tmp_path, with_status=True)
    h.pipeline = type(h.pipeline)(  # same pipeline, told which apps this collector sends
        h.pipeline._sources,
        h.pipeline._mapper,
        h.pipeline._sender,
        h.metrics,
        h.retry,
        status=h.pipeline._status,
        source_apps=("nginx",),
        clock=h.clock,
        rng=lambda: 1.0,
    )
    lines = [access(f"GET /{i} HTTP/1.1", 404) for i in range(3)]
    h.rig.write_lines(*lines)
    body = result_body(rejected=3)
    body["errors"] = [
        {"index": i, "errors": [{"loc": ["source_app"], "msg": "not permitted"}]} for i in range(3)
    ]
    h.server.script = [reply(207, body)]
    h.pipeline.step()
    status = json.loads((h.status_dir / "delivery_status.json").read_text())
    assert status["state"] == "halted"
    assert status["halt_reason"] == "events_rejected"
    assert "allowed_apps" in status["operator_action"]
    assert "nginx" in status["operator_action"]
    assert "never changes server permissions" in status["operator_action"]
    assert h.checkpoint_offset() == 0  # nothing committed, so a restart resends everything


def test_check_config_lists_the_source_apps_that_need_allowing() -> None:
    from soc_collector.cli import describe
    from soc_collector.config import parse_config
    from soc_collector.mapping import required_source_apps
    from soc_collector.secrets import ENV_API_KEY
    from tests.conftest import FAKE_KEY, base_config

    auth_only = parse_config(base_config(), {ENV_API_KEY: FAKE_KEY})
    assert required_source_apps(auth_only) == ("pam", "sshd", "su", "sudo")
    both = parse_config(
        base_config(
            sources=[
                {"path": "/var/log/auth.log", "timestamp_timezone": "UTC"},
                {"path": "/var/log/nginx/access.log", "kind": "nginx_access"},
            ]
        ),
        {ENV_API_KEY: FAKE_KEY},
    )
    assert required_source_apps(both) == ("nginx", "pam", "sshd", "su", "sudo")
    text = describe(both)
    assert "source_app values sent: nginx, pam, sshd, su, sudo" in text
    assert "allowed_apps" in text
    assert "nginx access log" in text
    nginx_only = parse_config(
        base_config(
            sources=[
                {
                    "path": "/var/log/nginx/error.log",
                    "kind": "nginx_error",
                    "timestamp_timezone": "UTC",
                }
            ]
        ),
        {ENV_API_KEY: FAKE_KEY},
    )
    assert required_source_apps(nginx_only) == ("nginx",)
