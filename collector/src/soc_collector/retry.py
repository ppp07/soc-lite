"""Backoff arithmetic and ``Retry-After`` parsing. Pure functions: no I/O, no clock of their own."""

from collections.abc import Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime

from soc_collector.config import RetryConfig
from soc_collector.regex import ascii_regex

_DELTA_SECONDS = ascii_regex(r"\d{1,7}")
_MAX_EXPONENT = 30  # keeps the arithmetic small; the delay is capped long before this matters


def backoff_delay(attempt: int, policy: RetryConfig, rng: Callable[[], float]) -> float:
    """Seconds to wait after the ``attempt``-th consecutive failure (1 = the first).

    Exponential from ``base_delay_seconds``, capped at ``max_delay_seconds``. Jitter spreads the
    delay over ``[ceiling * (1 - jitter), ceiling]`` so a fleet of collectors that lost the same
    server does not return in lockstep. The result never exceeds ``max_delay_seconds``.
    """
    if attempt < 1:
        msg = "attempt starts at 1"
        raise ValueError(msg)
    ceiling = min(
        policy.max_delay_seconds,
        policy.base_delay_seconds * 2 ** min(attempt - 1, _MAX_EXPONENT),
    )
    floor = ceiling * (1.0 - policy.jitter)
    return float(floor + (ceiling - floor) * min(max(rng(), 0.0), 1.0))


def parse_retry_after(value: str | None, *, now: datetime, cap: float) -> float | None:
    """A valid ``Retry-After`` as seconds (never more than ``cap``), else None.

    Valid forms are RFC 9110's: a non-negative integer of seconds, or an HTTP date. Anything
    else (negative, fractional, garbage, a date without a zone) is ignored, never guessed.
    """
    if value is None:
        return None
    text = value.strip()
    if _DELTA_SECONDS.fullmatch(text):
        return min(float(int(text)), cap)
    try:
        when = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when.tzinfo is None:
        return None
    seconds = (when.astimezone(UTC) - now.astimezone(UTC)).total_seconds()
    return min(max(seconds, 0.0), cap)
