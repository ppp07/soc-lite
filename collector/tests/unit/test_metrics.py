"""Counters: bounded vocabulary, folding of unknown labels, no free text."""

import json
import threading

import pytest

from soc_collector.mapping import DropReason
from soc_collector.metrics import Counter, Gauge, Metrics, label_vocabulary
from soc_collector.parsers import FailureReason, RecordKind, SuppressReason
from soc_collector.sender import FailureKind, HttpClass
from soc_collector.tailer import NoticeKind


def test_counters_start_at_zero_and_count() -> None:
    m = Metrics()
    assert m.value(Counter.LINES_READ) == 0
    m.inc(Counter.LINES_READ, amount=3)
    m.inc(Counter.LINES_READ)
    assert m.value(Counter.LINES_READ) == 4


def test_labelled_counters_total_and_split() -> None:
    m = Metrics()
    m.inc(Counter.DELIVERY_FAILURES, FailureKind.TIMEOUT)
    m.inc(Counter.DELIVERY_FAILURES, "timeout")
    m.inc(Counter.DELIVERY_FAILURES, FailureKind.NETWORK)
    assert m.value(Counter.DELIVERY_FAILURES, "timeout") == 2
    assert m.value(Counter.DELIVERY_FAILURES) == 3


def test_an_unknown_label_is_folded_into_other() -> None:
    m = Metrics()
    for text in ("alice", "203.0.113.9", "x" * 5000, "../etc/passwd", ""):
        m.inc(Counter.PARSE_FAILURES, text)
    assert m.value(Counter.PARSE_FAILURES, "other") == 5
    assert set(m.snapshot()["counters"]["parse_failures"]) == {"other"}


def test_misuse_is_a_programming_error() -> None:
    m = Metrics()
    with pytest.raises(ValueError, match="no label"):
        m.inc(Counter.LINES_READ, "x")
    with pytest.raises(ValueError, match="only go up"):
        m.inc(Counter.LINES_READ, amount=-1)


def test_label_vocabularies_are_exactly_the_closed_enumerations() -> None:
    expected = {
        Counter.RECORDS_PARSED: RecordKind,
        Counter.LINES_SUPPRESSED: SuppressReason,
        Counter.PARSE_FAILURES: FailureReason,
        Counter.EVENTS_DROPPED: DropReason,
        Counter.HTTP_RESPONSES: HttpClass,
        Counter.DELIVERY_FAILURES: FailureKind,
        Counter.SOURCE_NOTICES: NoticeKind,
    }
    for counter, enum in expected.items():
        assert set(label_vocabulary(counter)) == {m.value for m in enum}
    assert label_vocabulary(Counter.LINES_READ) == []


def test_series_count_is_bounded_by_the_vocabularies() -> None:
    m = Metrics()
    for counter in Counter:
        vocabulary = label_vocabulary(counter)
        if vocabulary:
            for label in vocabulary:
                m.inc(counter, label)
        else:
            m.inc(counter)
    for index in range(2000):
        m.inc(Counter.SOURCE_NOTICES, f"user{index}")
    labelled = sum(len(label_vocabulary(c)) for c in Counter)
    plain = sum(1 for c in Counter if not label_vocabulary(c))
    assert m.series_count() == plain + labelled + 1  # +1: the single folded "other"


def test_snapshot_is_json_serialisable_and_sorted() -> None:
    m = Metrics()
    m.inc(Counter.HTTP_RESPONSES, HttpClass.SUCCESS)
    m.set_gauge(Gauge.PENDING_EVENTS, 12)
    snapshot = json.loads(json.dumps(m.snapshot()))
    assert snapshot["counters"]["http_responses"] == {"2xx": 1}
    assert snapshot["gauges"]["pending_events"] == 12
    assert list(snapshot["counters"]) == sorted(snapshot["counters"])


def test_counting_is_thread_safe() -> None:
    m = Metrics()

    def work() -> None:
        for _ in range(2000):
            m.inc(Counter.LINES_READ)

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert m.value(Counter.LINES_READ) == 16000
