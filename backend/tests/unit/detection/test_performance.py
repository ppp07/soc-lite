"""Throughput guards. Bounds are generous (CI machines vary): they catch accidental
quadratic behaviour, not small regressions."""

import random
import time
from datetime import timedelta

from app.modules.detection.normalization import normalize_events
from app.modules.detection.rules import ALL_RULES
from tests.unit.detection.helpers import T0, doc

N = 100_000


def make_docs() -> list[dict[str, object]]:
    rng = random.Random(1234)  # noqa: S311 - deterministic simulated data, not security
    docs = []
    for _i in range(N):
        docs.append(
            doc(
                rng.random() * 3600,
                category=rng.choice(["authentication", "web", "network"]),
                outcome=rng.choice(["failure", "success", "unknown"]),
                ip=f"198.51.100.{rng.randrange(1, 250)}",
                user=f"user{rng.randrange(200)}",
                status=rng.choice([None, 200, 401, 403, 404]),
                action=rng.choice(["login", "get", "access.denied", "conn"]),
            )
        )
    return docs


def test_normalize_and_evaluate_100k_events_within_budget() -> None:
    docs = make_docs()
    start = time.perf_counter()
    events, skipped = normalize_events(docs)
    normalize_seconds = time.perf_counter() - start
    assert skipped == 0
    assert len(events) == N
    assert normalize_seconds < 10

    now = T0 + timedelta(hours=1)
    for rule in ALL_RULES:
        started = time.perf_counter()
        rule.evaluate(events, rule.default_params(), now)
        elapsed = time.perf_counter() - started
        assert elapsed < 5, f"{rule.key} took {elapsed:.2f}s for {N} events"


def test_single_source_flood_is_linear() -> None:
    """One IP producing 100k failures: bursts must be found in one pass, not pairwise."""
    docs = [doc(i * 0.001) for i in range(N)]
    events, _ = normalize_events(docs)
    for key in ("auth.repeated_failed_login", "auth.brute_force", "auth.success_after_failures"):
        rule = next(r for r in ALL_RULES if r.key == key)
        started = time.perf_counter()
        detections = rule.evaluate(events, rule.default_params(), T0 + timedelta(hours=1))
        assert time.perf_counter() - started < 5
        if key != "auth.success_after_failures":
            assert len(detections) == 1
            assert detections[0].count == N
