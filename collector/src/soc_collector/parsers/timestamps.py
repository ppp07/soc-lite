"""Timestamps: RFC 3339 and legacy (zone-less, year-less) syslog, always to timezone-aware UTC.

Legacy timestamps are interpreted in the *configured* timezone of the source; there is no
default and UTC is never assumed. The year is inferred from a reference clock, never guessed:
a timestamp that cannot be placed safely is a failure, not a plausible-looking wrong answer.
"""

from datetime import UTC, datetime, timedelta, timezone, tzinfo

from soc_collector.parsers.base import FailureReason
from soc_collector.regex import ascii_regex

MAX_FUTURE_SKEW = timedelta(minutes=5)  # the backend rejects timestamps further ahead
MAX_LEGACY_AGE = timedelta(days=366)  # a legacy line cannot be older than this vs. the reference
# A year rollback is only accepted when the current-year reading is at least this far ahead of
# the reference. A genuine December line read in January is ~11-12 months ahead as "this year";
# a line only minutes or days ahead is clock skew or garbage, and rolling it back would silently
# assign a year-old timestamp.
MIN_ROLLBACK_AHEAD = timedelta(days=30)
MIN_YEAR = 2000  # the backend rejects earlier years
_YEARS_BACK = 8  # enough to find the previous 29 February

_MONTHS = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
    )
}
_ISO = ascii_regex(
    r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?(Z|[+-]\d{2}:?\d{2})"
)
_LEGACY = ascii_regex(r"([A-Z][a-z]{2}) ([ 0-3]\d) (\d{2}):(\d{2}):(\d{2})")


class TimestampError(Exception):
    """Carries a failure code only, never the offending text."""

    def __init__(self, reason: FailureReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def parse_iso(text: str, now: datetime) -> tuple[datetime, bool]:
    """Parse an RFC 3339 timestamp. It carries its own offset, so no timezone is involved."""
    match = _ISO.fullmatch(text)
    if match is None:
        raise TimestampError(FailureReason.BAD_TIMESTAMP)
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    fraction = match.group(7) or ""
    micro = int((fraction + "000000")[:6])
    zone = match.group(8)
    try:
        if zone == "Z":
            offset = UTC
        else:
            digits = zone[1:].replace(":", "")
            delta = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
            if int(digits[2:]) > 59:
                raise TimestampError(FailureReason.BAD_TIMESTAMP)
            offset = timezone(-delta if zone[0] == "-" else delta)
        instant = datetime(year, month, day, hour, minute, second, micro, tzinfo=offset)
        instant = instant.astimezone(UTC)
    except (ValueError, OverflowError):
        raise TimestampError(FailureReason.BAD_TIMESTAMP) from None
    _check_range(instant, now)
    return instant, False


_TIME_LOCAL = ascii_regex(
    r"(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})"
)


def parse_time_local(text: str, now: datetime) -> datetime:
    """Parse nginx ``$time_local`` (``05/Dec/2026:13:55:36 +0530``) to UTC.

    nginx always writes English month abbreviations (it does not localize them), so the table
    here is fixed and never locale-dependent. The offset is part of the line, so no timezone is
    configured or assumed.
    """
    match = _TIME_LOCAL.fullmatch(text)
    if match is None or match.group(2) not in _MONTHS:
        raise TimestampError(FailureReason.BAD_TIMESTAMP)
    day, year, hour, minute, second = (int(match.group(i)) for i in (1, 3, 4, 5, 6))
    sign, off_hours, off_minutes = match.group(7), int(match.group(8)), int(match.group(9))
    if off_minutes > 59:
        raise TimestampError(FailureReason.BAD_TIMESTAMP)
    try:
        delta = timedelta(hours=off_hours, minutes=off_minutes)
        offset = timezone(-delta if sign == "-" else delta)
        instant = datetime(
            year, _MONTHS[match.group(2)], day, hour, minute, second, tzinfo=offset
        ).astimezone(UTC)
    except (ValueError, OverflowError):
        raise TimestampError(FailureReason.BAD_TIMESTAMP) from None
    _check_range(instant, now)
    return instant


def parse_local(naive: datetime, tz: tzinfo, now: datetime) -> tuple[datetime, bool]:
    """A complete wall-clock time (the year is in the line) in the configured ``tz`` to UTC.

    Used by the nginx error log. Returns ``(instant, ambiguous)``; a time inside a DST
    spring-forward gap is rejected (``NONEXISTENT_LOCAL_TIME``) and an ambiguous one takes the
    earlier instant, exactly as for legacy syslog timestamps.
    """
    instant, ambiguous, nonexistent = _local_to_utc(naive, tz)
    if nonexistent:
        raise TimestampError(FailureReason.NONEXISTENT_LOCAL_TIME)
    _check_range(instant, now)
    return instant, ambiguous


def _check_range(instant: datetime, now: datetime) -> None:
    if instant.year < MIN_YEAR:
        raise TimestampError(FailureReason.BAD_TIMESTAMP)
    if instant > now + MAX_FUTURE_SKEW:
        raise TimestampError(FailureReason.TIMESTAMP_IN_FUTURE)


def _local_to_utc(naive: datetime, tz: tzinfo) -> tuple[datetime, bool, bool]:
    """(instant, ambiguous, nonexistent) for a wall-clock time in ``tz``.

    Ambiguous (clocks went back): the earlier of the two instants is returned. Nonexistent
    (clocks jumped forward): the instant is the pre-transition interpretation, for ordering
    only; the caller must reject it.
    """
    first = naive.replace(tzinfo=tz, fold=0)
    second = naive.replace(tzinfo=tz, fold=1)
    instant = first.astimezone(UTC)
    nonexistent = instant.astimezone(tz).replace(tzinfo=None) != naive
    ambiguous = not nonexistent and first.utcoffset() != second.utcoffset()
    return instant, ambiguous, nonexistent


def parse_legacy(
    text: str, tz: tzinfo, reference: datetime, now: datetime
) -> tuple[datetime, bool]:
    """Parse ``Dec  3 19:39:34`` as local time in ``tz``, inferring the year.

    ``reference`` is the clock the line is expected not to be later than: ``now`` for a live
    tail, or the file's modification time when reading existing content, so an old rotated file
    gets the year it was written in and not the current one. The latest year that does not put
    the instant after ``reference`` (+5 min skew) wins, which is what turns a "Dec 31" line
    read on 1 January into last year. A line that would be ahead by minutes to weeks is a
    failure (``TIMESTAMP_IN_FUTURE``), not a year to guess. Anything older than 366 days before
    ``reference``, or a date that does not exist in any recent year, is rejected.
    """
    match = _LEGACY.fullmatch(text)
    if match is None or match.group(1) not in _MONTHS:
        raise TimestampError(FailureReason.BAD_TIMESTAMP)
    month = _MONTHS[match.group(1)]
    day, hour, minute, second = (int(match.group(i)) for i in (2, 3, 4, 5))
    anchor = min(reference, now)
    ceiling = anchor + MAX_FUTURE_SKEW
    top = reference.astimezone(tz).year + 1
    constructible = False
    for year in range(top, top - _YEARS_BACK - 1, -1):
        try:
            naive = datetime(year, month, day, hour, minute, second)
        except ValueError:  # impossible date this year (31 Apr, 29 Feb in a common year)
            continue
        constructible = True
        instant, ambiguous, nonexistent = _local_to_utc(naive, tz)
        if instant > ceiling:
            if instant - anchor < MIN_ROLLBACK_AHEAD:
                raise TimestampError(FailureReason.TIMESTAMP_IN_FUTURE)
            continue  # a year-end rollover: the line belongs to an earlier year
        if nonexistent:
            raise TimestampError(FailureReason.NONEXISTENT_LOCAL_TIME)
        if instant < reference - MAX_LEGACY_AGE:
            raise TimestampError(FailureReason.YEAR_UNRESOLVABLE)
        _check_range(instant, now)
        return instant, ambiguous
    raise TimestampError(
        FailureReason.YEAR_UNRESOLVABLE if constructible else FailureReason.BAD_TIMESTAMP
    )
