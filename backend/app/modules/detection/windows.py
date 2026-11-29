"""Sliding-window helpers. Pure functions over sorted timestamps: O(n) per call."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta


@dataclass(frozen=True, slots=True)
class Burst:
    """A run of events ``[start, stop)`` (indices into the input) forming one detection."""

    start: int
    stop: int

    @property
    def count(self) -> int:
        return self.stop - self.start


def find_bursts(times: Sequence[datetime], window: timedelta, threshold: int) -> list[Burst]:
    """Non-overlapping bursts of at least ``threshold`` events within ``window``.

    ``times`` must be sorted ascending. A burst begins at the earliest event whose following
    ``threshold - 1`` events all fall within ``window`` of it, then absorbs every further event
    that arrives within ``window`` of the previous one (a continuing attack is one detection,
    not many). Bursts separated by more than ``window`` of silence are reported separately.
    """
    bursts: list[Burst] = []
    n = len(times)
    i = 0
    while i + threshold <= n:
        if times[i + threshold - 1] - times[i] > window:
            i += 1
            continue
        stop = i + threshold
        while stop < n and times[stop] - times[stop - 1] <= window:
            stop += 1
        bursts.append(Burst(i, stop))
        i = stop
    return bursts


def bucket_start(moment: datetime, window: timedelta) -> datetime:
    """Start of the fixed, epoch-aligned bucket of size ``window`` containing ``moment``."""
    seconds = int(window.total_seconds())
    epoch = int(moment.timestamp())
    return datetime.fromtimestamp(epoch - epoch % seconds, tz=moment.tzinfo)
