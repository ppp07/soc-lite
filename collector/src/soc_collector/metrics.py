"""Lightweight operational counters with a closed, bounded label vocabulary.

No monitoring stack, no listener: ``Metrics.snapshot()`` is a plain dict that the pipeline logs
and writes to the status file. Every counter has a fixed name and, at most, one label whose
values come from a closed enumeration, so the number of series is a constant no matter what the
logs contain. An unknown label value is folded into ``other``; usernames, addresses, paths, raw
lines and keys can never become a label because there is no code path that accepts free text.
"""

import threading
from enum import StrEnum
from typing import Any

from soc_collector.mapping import DropReason
from soc_collector.parsers import FailureReason, RecordKind, SuppressReason
from soc_collector.sender import FailureKind, HttpClass
from soc_collector.tailer import NoticeKind

OTHER = "other"


class Counter(StrEnum):
    LINES_READ = "lines_read"
    RECORDS_PARSED = "records_parsed"  # label: record kind
    LINES_SUPPRESSED = "lines_suppressed"  # label: reason (a duplicate of another line's event)
    LINES_IGNORED = "lines_ignored"  # well-formed lines that are not authentication events
    PARSE_FAILURES = "parse_failures"  # label: reason code
    EVENTS_DROPPED = "events_dropped"  # label: reason (not published by policy)
    EVENTS_QUEUED = "events_queued"  # mapped and handed to delivery
    EVENTS_SENT = "events_sent"  # newly stored by the server
    EVENTS_DUPLICATE = "events_duplicate"  # confirmed, but the server already had them
    EVENTS_REJECTED = "events_rejected"  # refused by the server: delivery halts, not skipped
    BATCHES_ATTEMPTED = "batches_attempted"  # every HTTP attempt, retries included
    BATCHES_ACCEPTED = "batches_accepted"
    RETRY_ATTEMPTS = "retry_attempts"  # attempts that repeat an earlier failed one
    HTTP_RESPONSES = "http_responses"  # label: status class (2xx, 4xx, ...), or none
    DELIVERY_FAILURES = "delivery_failures"  # label: failure kind
    CHECKPOINT_COMMITS = "checkpoint_commits"
    CHECKPOINT_COMMIT_ERRORS = "checkpoint_commit_errors"
    SOURCE_NOTICES = "source_notices"  # label: notice kind
    ROTATION_GAPS = "rotation_gaps"  # also counted in source_notices; kept for visibility
    SOURCE_RECOVERIES = "source_recoveries"  # a source problem ended
    BATCH_SPLITS = "batch_splits"  # a batch exceeded the body limit and was halved


class Gauge(StrEnum):
    PENDING_EVENTS = "pending_events"  # mapped, not yet confirmed
    IN_FLIGHT_LINES = "in_flight_lines"  # read from the logs, not yet committed
    POLLING_PAUSED = "polling_paused"  # 1 while backpressure or a halt stops reading
    CONSECUTIVE_FAILURES = "consecutive_failures"
    NEXT_ATTEMPT_IN_SECONDS = "next_attempt_in_seconds"
    EFFECTIVE_BATCH_LIMIT = "effective_batch_limit"
    SOURCES_WITH_PROBLEMS = "sources_with_problems"  # sources currently missing/unreadable/unsafe


def _values(enum: type[StrEnum]) -> frozenset[str]:
    return frozenset(member.value for member in enum)


_LABELS: dict[Counter, frozenset[str]] = {
    Counter.RECORDS_PARSED: _values(RecordKind),
    Counter.LINES_SUPPRESSED: _values(SuppressReason),
    Counter.PARSE_FAILURES: _values(FailureReason),
    Counter.EVENTS_DROPPED: _values(DropReason),
    Counter.HTTP_RESPONSES: _values(HttpClass),
    Counter.DELIVERY_FAILURES: _values(FailureKind),
    Counter.SOURCE_NOTICES: _values(NoticeKind),
}


class Metrics:
    """Thread-safe counters. ``inc`` never raises for a bad label; it folds it into ``other``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._plain: dict[Counter, int] = {c: 0 for c in Counter if c not in _LABELS}
        self._labelled: dict[Counter, dict[str, int]] = {c: {} for c in _LABELS}
        self._gauges: dict[Gauge, float] = dict.fromkeys(Gauge, 0)

    def inc(self, counter: Counter, label: str | StrEnum | None = None, amount: int = 1) -> None:
        if amount < 0:
            msg = "counters only go up"
            raise ValueError(msg)
        with self._lock:
            allowed = _LABELS.get(counter)
            if allowed is None:
                if label is not None:
                    msg = f"{counter.value} takes no label"
                    raise ValueError(msg)
                self._plain[counter] += amount
                return
            text = label.value if isinstance(label, StrEnum) else label
            key = text if text in allowed else OTHER
            series = self._labelled[counter]
            series[key] = series.get(key, 0) + amount

    def set_gauge(self, gauge: Gauge, value: float) -> None:
        with self._lock:
            self._gauges[gauge] = value

    def value(self, counter: Counter, label: str | StrEnum | None = None) -> int:
        with self._lock:
            if counter in self._plain:
                return self._plain[counter]
            series = self._labelled[counter]
            if label is None:
                return sum(series.values())
            text = label.value if isinstance(label, StrEnum) else label
            return series.get(text, 0)

    def series_count(self) -> int:
        """Distinct series currently held; bounded by the label vocabularies, never by input."""
        with self._lock:
            return len(self._plain) + sum(len(s) for s in self._labelled.values())

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            counters: dict[str, Any] = {c.value: n for c, n in self._plain.items()}
            counters.update({c.value: dict(sorted(s.items())) for c, s in self._labelled.items()})
            return {
                "counters": dict(sorted(counters.items())),
                "gauges": {g.value: v for g, v in self._gauges.items()},
            }


def label_vocabulary(counter: Counter) -> list[str]:
    """The only label values ``counter`` can ever carry (empty for an unlabelled counter)."""
    return sorted(_LABELS.get(counter, frozenset()))
