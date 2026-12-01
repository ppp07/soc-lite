import math
from collections.abc import Sequence
from datetime import timedelta
from typing import Any

from app.modules.detection.normalization import NormalizedEvent
from app.modules.events.schemas import Outcome, Severity
from app.modules.ml.features import (
    FEATURE_NAMES,
    FEATURES,
    N_FEATURES,
    WindowBuild,
    build_windows,
    display_value,
    to_matrix,
)
from tests.unit.ml.helpers import NOW, T0, WINDOW, event


def build(events: Sequence[NormalizedEvent], **kw: Any) -> WindowBuild:
    args: dict[str, Any] = {"window": WINDOW, "now": NOW, "min_events": 5, "max_windows": 1000}
    args.update(kw)
    return build_windows(events, **args)


def test_no_events_gives_no_windows_and_an_empty_matrix() -> None:
    result = build([])
    assert result.windows == []
    assert to_matrix(result.windows).shape == (0, N_FEATURES)


def test_one_vector_per_entity_and_window_with_the_expected_width() -> None:
    events = [event(i, ip="10.0.0.1") for i in range(6)] + [
        event(i, ip="10.0.0.2") for i in range(7)
    ]
    result = build(events)
    assert [w.entity_key for w in result.windows] == ["ip:10.0.0.1", "ip:10.0.0.2"]
    assert all(len(w.vector) == N_FEATURES == len(FEATURE_NAMES) for w in result.windows)


def test_windows_with_too_little_evidence_are_skipped_not_scored() -> None:
    result = build([event(i) for i in range(4)])
    assert result.windows == []
    assert result.skipped_too_few_events == 1


def test_a_window_that_has_not_finished_is_never_featurized() -> None:
    now = T0 + timedelta(minutes=10)  # the 10:00-10:15 window is still open
    result = build([event(i) for i in range(20)], now=now)
    assert result.windows == []
    assert result.skipped_incomplete == 20


def test_ratios_and_counts_reflect_the_events() -> None:
    events = [event(i, outcome=Outcome.FAILURE, username=f"u{i % 3}") for i in range(10)]
    vector = dict(zip(FEATURE_NAMES, build(events).windows[0].vector, strict=True))
    assert vector["failure_ratio"] == 1.0
    assert vector["success_ratio"] == 0.0
    spec = {f.name: f for f in FEATURES}["distinct_users"]
    assert round(display_value(spec, vector["distinct_users"])) == 3


def test_extreme_and_degenerate_inputs_stay_finite() -> None:
    events = [
        event(i, username=None, destination=None, severity=Severity.CRITICAL) for i in range(5000)
    ]
    (window,) = build(events).windows
    assert all(math.isfinite(v) for v in window.vector)
    assert window.event_count == 5000
    assert len(window.event_ids) == 100  # evidence ids are capped like rule evidence


def test_same_input_gives_same_output_regardless_of_order() -> None:
    events = [event(i, username=f"u{i % 4}") for i in range(30)]
    forward = build(events).windows[0].vector
    backward = build(list(reversed(events))).windows[0].vector
    assert forward == backward


def test_window_cap_keeps_the_most_recent_windows() -> None:
    events = []
    for w in range(5):
        events += [event(i + w * 1000, at=T0 + w * WINDOW) for i in range(6)]
    result = build(events, max_windows=2)
    assert result.truncated is True
    assert [w.window_start for w in result.windows] == [T0 + 3 * WINDOW, T0 + 4 * WINDOW]
