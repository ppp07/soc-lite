"""Event filter construction: typed, exact or range, never a pattern (ADR-0016 section 4)."""

import random

import pytest

from app.modules.events.repository import EventFilter, build_query, prefix_upper_bound
from app.modules.events.schemas import Category


def test_no_filter_builds_no_query() -> None:
    assert build_query(EventFilter()) == {}


def test_exact_metadata_filters_are_plain_equality() -> None:
    query = build_query(
        EventFilter(method="GET", status_code=404, path="/a.b", host="x.test", username="bob")
    )
    assert query == {
        "metadata.method": "GET",
        "metadata.status_code": 404,
        "metadata.path": "/a.b",
        "metadata.host": "x.test",
        "metadata.username": "bob",
    }


def test_a_status_class_is_a_half_open_range() -> None:
    assert build_query(EventFilter(status_class=4))["metadata.status_code"] == {
        "$gte": 400,
        "$lt": 500,
    }


def test_a_prefix_is_a_range_and_contains_no_regex() -> None:
    query = build_query(EventFilter(path_prefix="/admin", category=Category.WEB))
    assert query["metadata.path"] == {"$gte": "/admin", "$lt": "/admio"}
    assert "$regex" not in repr(query)


@pytest.mark.parametrize("hostile", ["/a.*", "^/a", "/a|/b", "(/a)", "/a$", "/[a-z]", "$ne", "{}"])
def test_regex_metacharacters_in_a_prefix_stay_literal(hostile: str) -> None:
    low, high = build_query(EventFilter(path_prefix=hostile))["metadata.path"].values()
    assert low == hostile
    assert hostile < high
    # Strings that a regex reading would match are outside the range.
    for lookalike in ("/abc", "/a", "a", "/b"):
        assert not (low <= lookalike < high), (hostile, lookalike)


def test_the_range_is_exactly_starts_with_over_random_strings() -> None:
    rng = random.Random(7)  # noqa: S311 - deterministic test data
    alphabet = ["a", "b", "/", ".", "é", "\U0001f600", "￿", "퟿", "", "\U0010ffff"]
    for _ in range(4000):
        prefix = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 4)))
        try:
            bound = prefix_upper_bound(prefix)
        except ValueError:  # only a prefix of nothing but U+10FFFF; the API refuses it with 422
            assert set(prefix) == {"\U0010ffff"}
            continue
        probe = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 6)))
        assert probe.startswith(prefix) == (prefix <= probe < bound), (prefix, probe)
        extended = prefix + probe
        assert prefix <= extended < bound  # anything that extends the prefix is inside


def test_the_bound_is_valid_utf8_even_next_to_the_surrogate_block() -> None:
    assert prefix_upper_bound("퟿").encode() == "".encode()
    assert prefix_upper_bound("a\U0010ffff") == "b"  # carries into the previous character
    assert prefix_upper_bound("\U0010ffff\U0010ffff" + "a") == "\U0010ffff\U0010ffffb"


def test_a_prefix_of_only_the_highest_code_point_has_no_bound() -> None:
    with pytest.raises(ValueError, match="no upper bound"):
        prefix_upper_bound("\U0010ffff\U0010ffff")
