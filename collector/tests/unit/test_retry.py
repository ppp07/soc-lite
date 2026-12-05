"""Backoff arithmetic and Retry-After parsing."""

import random
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime

import pytest

from soc_collector.config import RetryConfig
from soc_collector.retry import backoff_delay, parse_retry_after

NOW = datetime(2026, 12, 4, 12, 0, 0, tzinfo=UTC)
POLICY = RetryConfig(max_attempts=6, base_delay_seconds=1, max_delay_seconds=60, jitter=0)


def test_exponential_growth_up_to_the_cap() -> None:
    delays = [backoff_delay(n, POLICY, lambda: 1.0) for n in range(1, 10)]
    assert delays == [1, 2, 4, 8, 16, 32, 60, 60, 60]


def test_jitter_stays_inside_its_band_and_never_exceeds_the_cap() -> None:
    policy = RetryConfig(base_delay_seconds=2, max_delay_seconds=30, jitter=0.5)
    rng = random.Random(7)  # noqa: S311 - deterministic test randomness
    for attempt in range(1, 40):
        ceiling = min(30, 2 * 2 ** (attempt - 1))
        delay = backoff_delay(attempt, policy, rng.random)
        assert ceiling * 0.5 <= delay <= ceiling <= 30


def test_jitter_actually_varies() -> None:
    policy = RetryConfig(jitter=1.0)
    values = {backoff_delay(3, policy, random.Random(seed).random) for seed in range(20)}  # noqa: S311
    assert len(values) > 10


def test_enormous_attempt_numbers_do_not_overflow() -> None:
    assert backoff_delay(10**9, POLICY, lambda: 1.0) == 60


def test_attempts_start_at_one() -> None:
    with pytest.raises(ValueError, match="starts at 1"):
        backoff_delay(0, POLICY, lambda: 0.5)


@pytest.mark.parametrize(
    ("value", "expected"),
    [("0", 0), ("1", 1), ("120", 120), (" 7 ", 7), ("99999", 300), ("9999999", 300)],
)
def test_retry_after_seconds(value: str, expected: float) -> None:
    assert parse_retry_after(value, now=NOW, cap=300) == expected


def test_retry_after_http_date() -> None:
    future = format_datetime(NOW + timedelta(seconds=90), usegmt=True)
    past = format_datetime(NOW - timedelta(seconds=90), usegmt=True)
    far = format_datetime(NOW + timedelta(days=3), usegmt=True)
    assert parse_retry_after(future, now=NOW, cap=300) == 90
    assert parse_retry_after(past, now=NOW, cap=300) == 0
    assert parse_retry_after(far, now=NOW, cap=300) == 300


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "  ",
        "-1",
        "1.5",
        "1e3",
        "+5",
        "abc",
        "12345678",
        "Mon, 32 Dec 2026 25:00:00 GMT",
        "Fri, 04 Dec 2026 12:00:00",
        "٣",
    ],
)
def test_invalid_retry_after_is_ignored(value: str | None) -> None:
    assert parse_retry_after(value, now=NOW, cap=300) is None
