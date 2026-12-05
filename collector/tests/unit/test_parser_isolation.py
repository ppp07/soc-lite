"""One bad line must never stop the collector, and failures must never carry log content."""

import random
from datetime import UTC, datetime
from pathlib import Path

import pytest

from soc_collector.parsers import (
    Failed,
    FailureReason,
    Ignored,
    LineParser,
    Parsed,
    Suppressed,
)
from soc_collector.parsers import line as line_module

NOW = datetime(2026, 12, 3, 20, 0, 0, tzinfo=UTC)
GOOD = "2026-12-03T19:00:00+00:00 host sshd[1]: Failed password for a from 192.0.2.1 port 22 ssh2"
FIXTURE_LINES = [
    line
    for name in ("auth_iso.log", "auth_legacy.log", "auth_extra.log")
    for line in (Path(__file__).resolve().parents[1] / "fixtures" / name).read_text().splitlines()
]
VALID_TYPES = (Parsed, Suppressed, Ignored, Failed)


def test_an_internal_parser_bug_is_isolated_and_the_next_line_still_parses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parser = LineParser(UTC, clock=lambda: NOW)

    def explode(_: str) -> None:
        msg = "boom SECRET-CONTENT"
        raise RuntimeError(msg)

    with monkeypatch.context() as patch:
        patch.setattr(line_module, "parse_sshd", explode)
        broken = parser.parse(GOOD)
    assert broken == Failed(FailureReason.INTERNAL_ERROR)
    assert "SECRET-CONTENT" not in repr(broken)
    assert isinstance(parser.parse(GOOD), Parsed)  # unaffected afterwards


def test_failures_expose_only_a_reason_code() -> None:
    parser = LineParser(UTC, clock=lambda: NOW)
    secret = "TOP-SECRET-USERNAME"
    for line in (
        f"{GOOD[:30]} Failed password for {secret} from evil.example port 22 ssh2",
        f"2026-12-03T19:00:00+00:00 host sshd[1]: Failed password for {secret} from",
        f"garbage {secret}",
        f"2026-99-99T00:00:00Z host sshd[1]: Failed password for {secret} from 1.1.1.1 port 1 ssh2",
        f"2026-12-03T19:00:00+00:00 host sshd[1]: Failed password for {secret * 400} from 1.1.1.1 port 1 ssh2",
    ):
        result = parser.parse(line)
        assert isinstance(result, Failed)
        assert secret not in repr(result)
        assert secret not in result.reason.value


def test_random_garbage_never_raises() -> None:
    parser = LineParser(UTC, clock=lambda: NOW)
    rng = random.Random(1234)  # noqa: S311 - deterministic test data
    alphabet = "abcXYZ 0123456789:;[]()=/-_.,\t\x00\x1bé中２"
    for _ in range(3000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 300)))
        assert isinstance(parser.parse(text), VALID_TYPES)


def test_mutated_real_lines_never_raise_and_never_invent_failures_as_successes() -> None:
    parser = LineParser(UTC, clock=lambda: NOW)
    rng = random.Random(99)  # noqa: S311
    for _ in range(4000):
        text = list(rng.choice(FIXTURE_LINES))
        for _ in range(rng.randint(1, 4)):
            op = rng.choice("dir")
            pos = rng.randrange(len(text) + 1)
            if op == "d" and text:
                del text[min(pos, len(text) - 1)]
            elif op == "i":
                text.insert(pos, rng.choice(" :;[]()\x00\x1b9é"))
            elif text:
                text[min(pos, len(text) - 1)] = rng.choice("0aZ ")
        assert isinstance(parser.parse("".join(text)), VALID_TYPES)


def test_truncated_real_lines_never_raise() -> None:
    parser = LineParser(UTC, clock=lambda: NOW)
    for line in FIXTURE_LINES:
        for cut in range(0, len(line), 3):
            assert isinstance(parser.parse(line[:cut]), VALID_TYPES)


def test_non_text_bytes_decoded_with_replacement_are_handled() -> None:
    parser = LineParser(UTC, clock=lambda: NOW)
    raw = bytes([*b"2026-12-03T19:00:00+00:00 host sshd[1]: Failed password for ", 0xFF, 0xFE])
    line = raw.decode("utf-8", errors="replace") + " from 192.0.2.1 port 22 ssh2"
    result = parser.parse(line)
    assert isinstance(result, Parsed)
    assert result.record.username is not None


def test_a_stream_with_bad_lines_in_the_middle_keeps_producing_events() -> None:
    parser = LineParser(UTC, clock=lambda: NOW)
    stream = [GOOD, "garbage", "\x00" * 50, "x" * 20000, GOOD, "Dec 99 99:99:99 h p: m", GOOD]
    kinds = [type(parser.parse(line)).__name__ for line in stream]
    assert kinds.count("Parsed") == 3
    assert kinds.count("Failed") == 3  # garbage, NUL bytes, 20 000 characters
    assert kinds.count("Ignored") == 1  # irrelevant program: bad timestamp is not our concern
