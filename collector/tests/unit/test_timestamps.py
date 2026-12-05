from datetime import UTC, datetime, tzinfo
from zoneinfo import ZoneInfo

import pytest

from soc_collector.parsers.base import FailureReason
from soc_collector.parsers.timestamps import TimestampError, parse_iso, parse_legacy

BERLIN = ZoneInfo("Europe/Berlin")
NEW_YORK = ZoneInfo("America/New_York")


def utc(
    year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0, micro: int = 0
) -> datetime:
    return datetime(year, month, day, hour, minute, second, micro, tzinfo=UTC)


def legacy(
    text: str, tz: tzinfo, now: datetime, reference: datetime | None = None
) -> tuple[datetime, bool]:
    return parse_legacy(text, tz, reference or now, now)


def reason(exc: pytest.ExceptionInfo[TimestampError]) -> FailureReason:
    return exc.value.reason


# --- ISO / RFC 3339 -------------------------------------------------------------------------

NOW = utc(2026, 12, 3, 20, 0, 0)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-12-03T19:39:00.190707+01:00", utc(2026, 12, 3, 18, 39, 0, 190707)),
        ("2026-12-03T18:39:00Z", utc(2026, 12, 3, 18, 39, 0)),
        ("2026-12-03T18:39:00.5Z", utc(2026, 12, 3, 18, 39, 0, 500000)),
        ("2026-12-03T18:39:00.123456789Z", utc(2026, 12, 3, 18, 39, 0, 123456)),
        ("2026-12-03T18:39:00,25Z", utc(2026, 12, 3, 18, 39, 0, 250000)),
        ("2026-12-03T13:39:00-05:00", utc(2026, 12, 3, 18, 39, 0)),
        ("2026-12-03T18:39:00+0000", utc(2026, 12, 3, 18, 39, 0)),
        ("2026-12-03T23:54:00+05:30", utc(2026, 12, 3, 18, 24, 0)),
    ],
)
def test_iso_converts_to_utc(text: str, expected: datetime) -> None:
    instant, ambiguous = parse_iso(text, NOW)
    assert instant == expected
    assert instant.tzinfo is UTC
    assert not ambiguous


@pytest.mark.parametrize(
    "text",
    [
        "2026-13-03T18:39:00Z",
        "2026-12-32T18:39:00Z",
        "2026-12-03T25:39:00Z",
        "2026-12-03T18:39:00",
        "2026-12-03 18:39:00Z",
        "2026-12-03T18:39:00+99:00",
        "2026-12-03T18:39:00+01:75",
        "1999-12-03T18:39:00Z",
        "garbage",
        "",
        "2026-12-03T18:39:00Zjunk",
        "\uff12\uff10\uff12\uff16-12-03T18:39:00Z",  # fullwidth digits
    ],
)
def test_iso_rejects_bad_input(text: str) -> None:
    with pytest.raises(TimestampError) as exc:
        parse_iso(text, NOW)
    assert reason(exc) is FailureReason.BAD_TIMESTAMP


def test_iso_future_is_limited_to_the_backend_skew() -> None:
    assert parse_iso("2026-12-03T20:04:00Z", NOW)  # 4 minutes ahead: accepted
    with pytest.raises(TimestampError) as exc:
        parse_iso("2026-12-03T20:06:00Z", NOW)  # 6 minutes ahead: the backend would reject it
    assert reason(exc) is FailureReason.TIMESTAMP_IN_FUTURE


# --- legacy: explicit timezone ---------------------------------------------------------------


def test_legacy_uses_the_configured_zone_not_utc() -> None:
    now = utc(2026, 12, 3, 20, 0, 0)
    assert legacy("Dec  3 19:39:34", BERLIN, now)[0] == utc(2026, 12, 3, 18, 39, 34)  # CET +1
    assert legacy("Dec  3 13:39:34", NEW_YORK, now)[0] == utc(2026, 12, 3, 18, 39, 34)  # EST -5
    assert legacy("Dec  3 18:39:34", UTC, now)[0] == utc(2026, 12, 3, 18, 39, 34)


def test_legacy_summer_time_offset() -> None:
    now = utc(2026, 8, 1, 12, 0, 0)
    assert legacy("Jul  3 12:00:00", BERLIN, now)[0] == utc(2026, 7, 3, 10, 0, 0)  # CEST +2


def test_same_wall_clock_differs_by_zone() -> None:
    now = utc(2026, 12, 3, 23, 0, 0)
    assert legacy("Dec  3 10:00:00", BERLIN, now)[0] != legacy("Dec  3 10:00:00", UTC, now)[0]


def test_legacy_accepts_zero_padded_and_space_padded_days() -> None:
    now = utc(2026, 12, 20, 0, 0, 0)
    assert legacy("Dec  3 10:00:00", UTC, now)[0] == legacy("Dec 03 10:00:00", UTC, now)[0]


# --- legacy: year inference ------------------------------------------------------------------


def test_december_line_read_in_january_belongs_to_last_year() -> None:
    now = utc(2027, 1, 1, 0, 30, 0)
    assert legacy("Dec 31 23:50:00", UTC, now)[0] == utc(2026, 12, 31, 23, 50, 0)
    assert legacy("Jan  1 00:10:00", UTC, now)[0] == utc(2027, 1, 1, 0, 10, 0)


def test_rollover_with_a_non_utc_zone_uses_the_local_year() -> None:
    # 2026-12-31T23:30Z is already 2027-01-01 00:30 in Berlin.
    now = utc(2026, 12, 31, 23, 30, 0)
    assert legacy("Jan  1 00:10:00", BERLIN, now)[0] == utc(2026, 12, 31, 23, 10, 0)
    assert legacy("Dec 31 23:50:00", BERLIN, now)[0] == utc(2026, 12, 31, 22, 50, 0)


def test_line_a_few_minutes_ahead_is_tolerated_across_new_year() -> None:
    now = utc(2026, 12, 31, 23, 58, 0)
    assert legacy("Jan  1 00:01:00", UTC, now)[0] == utc(2027, 1, 1, 0, 1, 0)


@pytest.mark.parametrize("text", ["Dec  3 20:30:00", "Dec  4 12:00:00", "Dec 20 00:00:00"])
def test_slightly_future_line_fails_instead_of_getting_a_year_ago(text: str) -> None:
    with pytest.raises(TimestampError) as exc:
        legacy(text, UTC, utc(2026, 12, 3, 20, 0, 0))
    assert reason(exc) is FailureReason.TIMESTAMP_IN_FUTURE


def test_within_skew_is_accepted() -> None:
    assert legacy("Dec  3 20:04:00", UTC, utc(2026, 12, 3, 20, 0, 0))[0] == utc(2026, 12, 3, 20, 4)


def test_historical_file_gets_the_year_from_its_reference_not_from_today() -> None:
    now = utc(2027, 1, 10, 12, 0, 0)
    mtime = utc(2025, 12, 21, 8, 0, 0)  # file last written in December 2025
    assert legacy("Dec 20 10:00:00", UTC, now, reference=mtime)[0] == utc(2025, 12, 20, 10, 0, 0)
    # Without the reference the caller would silently get 2026: this is why the tailer must
    # pass the modification time for content that already existed.
    assert legacy("Dec 20 10:00:00", UTC, now)[0] == utc(2026, 12, 20, 10, 0, 0)


def test_old_rotated_file_across_a_year_boundary() -> None:
    now = utc(2027, 6, 1, 0, 0, 0)
    mtime = utc(2027, 1, 2, 0, 0, 0)
    assert legacy("Dec 31 23:00:00", UTC, now, reference=mtime)[0] == utc(2026, 12, 31, 23, 0, 0)
    assert legacy("Jan  1 05:00:00", UTC, now, reference=mtime)[0] == utc(2027, 1, 1, 5, 0, 0)


def test_leap_day() -> None:
    assert legacy("Feb 29 10:00:00", UTC, utc(2028, 3, 1))[0] == utc(2028, 2, 29, 10)
    with pytest.raises(TimestampError) as exc:  # 29 Feb last existed 2024: too old to trust
        legacy("Feb 29 10:00:00", UTC, utc(2027, 3, 1))
    assert reason(exc) is FailureReason.YEAR_UNRESOLVABLE


@pytest.mark.parametrize("text", ["Feb 30 10:00:00", "Apr 31 10:00:00", "Dec  0 10:00:00"])
def test_impossible_dates_are_bad_timestamps(text: str) -> None:
    with pytest.raises(TimestampError) as exc:
        legacy(text, UTC, utc(2026, 12, 3))
    assert reason(exc) is FailureReason.BAD_TIMESTAMP


@pytest.mark.parametrize(
    "text",
    ["Foo  3 10:00:00", "dec  3 10:00:00", "Dec  3 25:00:00", "Dec  3 10:61:00", "Dec  3 10:00",
     "Dec  3 10:00:60x", "", "garbage garbage g"],
)  # fmt: skip
def test_malformed_legacy(text: str) -> None:
    with pytest.raises(TimestampError) as exc:
        legacy(text, UTC, utc(2026, 12, 3))
    assert reason(exc) is FailureReason.BAD_TIMESTAMP


# --- legacy: DST -----------------------------------------------------------------------------


def test_nonexistent_spring_forward_time_is_rejected_not_shifted_a_year() -> None:
    # Berlin 2026-03-29: 02:00 jumps to 03:00, so 02:30 never happened. The same wall time did
    # exist on 2025-03-29, which is exactly the wrong answer to avoid.
    now = utc(2026, 3, 30, 12, 0, 0)
    with pytest.raises(TimestampError) as exc:
        legacy("Mar 29 02:30:00", BERLIN, now)
    assert reason(exc) is FailureReason.NONEXISTENT_LOCAL_TIME
    assert legacy("Mar 29 01:59:59", BERLIN, now)[0] == utc(2026, 3, 29, 0, 59, 59)
    assert legacy("Mar 29 03:00:00", BERLIN, now)[0] == utc(2026, 3, 29, 1, 0, 0)


def test_ambiguous_fall_back_time_takes_the_earlier_instant_and_is_flagged() -> None:
    # Berlin 2026-10-25: 03:00 CEST falls back to 02:00 CET, so 02:30 happens twice.
    now = utc(2026, 10, 26, 12, 0, 0)
    instant, ambiguous = legacy("Oct 25 02:30:00", BERLIN, now)
    assert instant == utc(2026, 10, 25, 0, 30, 0)  # CEST, the first occurrence
    assert ambiguous
    before, flagged = legacy("Oct 25 01:30:00", BERLIN, now)
    after, flagged_after = legacy("Oct 25 03:30:00", BERLIN, now)
    assert not flagged
    assert not flagged_after
    assert before == utc(2026, 10, 24, 23, 30, 0)
    assert after == utc(2026, 10, 25, 2, 30, 0)


def test_new_york_dst_edges() -> None:
    now = utc(2026, 11, 2, 12, 0, 0)
    with pytest.raises(TimestampError) as exc:  # 2026-03-08 02:30 does not exist
        legacy("Mar  8 02:30:00", NEW_YORK, now)
    assert reason(exc) is FailureReason.NONEXISTENT_LOCAL_TIME
    instant, ambiguous = legacy("Nov  1 01:30:00", NEW_YORK, now)  # happens twice
    assert ambiguous
    assert instant == utc(2026, 11, 1, 5, 30, 0)  # EDT, the first occurrence


def test_future_nonexistent_candidate_is_not_mistaken_for_last_years() -> None:
    # Reference is before the gap, so "Mar 29 02:30" is simply in the future: a failure of the
    # future kind, not a year-old Mar 29 2025.
    with pytest.raises(TimestampError) as exc:
        legacy("Mar 29 02:30:00", BERLIN, utc(2026, 3, 29, 0, 0, 0))
    assert reason(exc) is FailureReason.TIMESTAMP_IN_FUTURE


def test_results_are_always_timezone_aware_utc() -> None:
    for tz in (UTC, BERLIN, NEW_YORK):
        instant, _ = legacy("Dec  3 10:00:00", tz, utc(2026, 12, 4))
        assert instant.tzinfo is UTC
        assert instant.utcoffset() is not None


def test_error_never_contains_the_input() -> None:
    marker = "SECRET-MARKER"
    with pytest.raises(TimestampError) as exc:
        parse_iso(marker, NOW)
    assert marker not in str(exc.value)
    assert marker not in repr(exc.value)
