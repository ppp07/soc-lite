"""auth.new_country_login and auth.impossible_travel (ADR-0017). Synthetic events and a
synthetic GeoIP database only."""

from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from app.modules.detection.normalization import NormalizedEvent, enrich_geo
from app.modules.detection.rules import RULES_BY_KEY
from app.modules.detection.rules.geo_auth import (
    ImpossibleTravel,
    ImpossibleTravelParams,
    NewCountryLogin,
    NewCountryLoginParams,
)
from app.modules.events.schemas import Severity
from app.modules.geoip import MmdbResolver, NullResolver
from tests.geo_fixture import (
    COUNTRY_ONLY_IP,
    LONDON_IP,
    NO_RADIUS_IP,
    NYC_IP,
    PARIS_IP,
    TOKYO_IP,
    build_test_db,
)
from tests.unit.detection.helpers import T0, ev, evs

DAY = 86_400
NOW = T0 + timedelta(days=10)


@pytest.fixture(scope="module")
def resolver(tmp_path_factory: pytest.TempPathFactory) -> MmdbResolver:
    return MmdbResolver(build_test_db(tmp_path_factory.mktemp("geo") / "t.mmdb"))


def login(at: float, ip: str, user: str = "alice", **kw: Any) -> NormalizedEvent:
    return ev(at, outcome="success", action="login", ip=ip, user=user, **kw)


def fail(at: float, ip: str, user: str = "alice") -> NormalizedEvent:
    return ev(at, outcome="failure", action="login", ip=ip, user=user)


def geo(resolver: MmdbResolver, events: list[NormalizedEvent]) -> list[NormalizedEvent]:
    return enrich_geo(evs(events), resolver)


def history(n: int = 6, ip: str = LONDON_IP, user: str = "alice") -> list[NormalizedEvent]:
    """n daily logins ending ~2 days before NOW."""
    return [login(DAY * (i + 1) + 0, ip, user) for i in range(n)]


NEW = NewCountryLogin()
TRAVEL = ImpossibleTravel()


def run_new(resolver: MmdbResolver, events: list[NormalizedEvent], **params: Any) -> list[Any]:
    p = NewCountryLoginParams(**params)
    return NEW.evaluate(geo(resolver, events), p, NOW)


def run_travel(resolver: MmdbResolver, events: list[NormalizedEvent], **params: Any) -> list[Any]:
    p = ImpossibleTravelParams(**params)
    return TRAVEL.evaluate(geo(resolver, events), p, T0 + timedelta(days=1))


# --- registration ----------------------------------------------------------------------------


def test_rules_are_registered_disabled_and_geo_dependent() -> None:
    geo_rules = {k for k, r in RULES_BY_KEY.items() if r.uses_geo}
    assert geo_rules == {"auth.new_country_login", "auth.impossible_travel"}
    assert all(not RULES_BY_KEY[k].enabled_by_default for k in geo_rules)


def test_defaults_validate_and_params_are_strict() -> None:
    NewCountryLoginParams()
    ImpossibleTravelParams()
    with pytest.raises(ValidationError):
        NewCountryLoginParams(unknown=1)  # type: ignore[call-arg]
    with pytest.raises(ValidationError):
        ImpossibleTravelParams(max_speed_kmh=50)
    with pytest.raises(ValidationError):
        NewCountryLoginParams(severity=Severity.HIGH, escalated_severity=Severity.LOW)


# --- enrich_geo ------------------------------------------------------------------------------


def test_enrichment_skips_private_and_unknown_and_does_not_mutate(resolver: MmdbResolver) -> None:
    events = [login(0, LONDON_IP), login(1, "10.0.0.5"), login(2, "1.1.1.1")]
    out = enrich_geo(events, resolver)
    assert [e.geo is not None for e in out] == [True, False, False]
    assert all(e.geo is None for e in events)  # originals untouched


def test_enrichment_without_a_database_is_a_no_op() -> None:
    events = [login(0, LONDON_IP)]
    assert enrich_geo(events, NullResolver()) is events


# --- new country -----------------------------------------------------------------------------


def test_new_country_for_an_established_account_alerts_low(resolver: MmdbResolver) -> None:
    out = run_new(resolver, [*history(), login(DAY * 10 - 600, NYC_IP)])
    assert len(out) == 1
    d = out[0]
    assert d.rule_key == "auth.new_country_login"
    assert d.entity_key == "user:alice|country:US"
    assert d.severity is Severity.LOW
    assert d.users == ("alice",)
    assert d.ips == (NYC_IP,)
    assert d.details["country"] == "US"
    assert d.details["known_countries"] == "GB"
    assert d.details["prior_located_logins"] == 6
    assert len(d.evidence_event_ids) == 1
    assert "estimate" in d.description  # the caveat travels with the alert
    assert "configured severity low" in d.severity_reason


def test_a_known_country_never_alerts_even_from_a_new_ip(resolver: MmdbResolver) -> None:
    other_london_ip = "81.2.69.99"
    assert run_new(resolver, [*history(), login(DAY * 10 - 600, other_london_ip)]) == []


def test_unestablished_account_does_not_alert(resolver: MmdbResolver) -> None:
    assert run_new(resolver, [*history(2), login(DAY * 10 - 600, NYC_IP)]) == []


def test_missing_geo_is_neither_baseline_nor_alert(resolver: MmdbResolver) -> None:
    # Unlocated (private) logins do not establish an account...
    assert run_new(resolver, [*history(6, ip="10.0.0.5"), login(DAY * 10 - 600, NYC_IP)]) == []
    # ...and a login whose location is unknown never alerts, however established the account.
    assert run_new(resolver, [*history(), login(DAY * 10 - 600, "1.1.1.1")]) == []
    assert run_new(resolver, [*history(), login(DAY * 10 - 600, "10.9.9.9")]) == []


def test_old_new_country_outside_the_recent_window_is_baseline_not_alert(
    resolver: MmdbResolver,
) -> None:
    events = [*history(), login(DAY * 3, NYC_IP)]  # US three days ago: not recent
    assert run_new(resolver, events) == []


def test_alerts_once_per_new_country(resolver: MmdbResolver) -> None:
    events = [*history(), login(DAY * 10 - 900, NYC_IP), login(DAY * 10 - 300, NYC_IP)]
    assert len(run_new(resolver, events)) == 1
    events = [*history(), login(DAY * 10 - 900, NYC_IP), login(DAY * 10 - 300, TOKYO_IP)]
    assert {d.details["country"] for d in run_new(resolver, events)} == {"US", "JP"}


def test_accounts_are_independent(resolver: MmdbResolver) -> None:
    events = [
        *history(user="alice"),
        *history(user="bob", ip=NYC_IP),
        login(DAY * 10 - 600, NYC_IP),
    ]
    out = run_new(resolver, events)
    assert [d.users for d in out] == [("alice",)]


def test_events_without_a_username_are_ignored(resolver: MmdbResolver) -> None:
    anon = [ev(DAY * (i + 1), outcome="success", ip=LONDON_IP) for i in range(6)]
    anon.append(ev(DAY * 10 - 600, outcome="success", ip=NYC_IP))
    assert run_new(resolver, anon) == []


def test_failures_from_the_same_ip_escalate_to_high_with_the_reason(resolver: MmdbResolver) -> None:
    t = DAY * 10 - 600
    events = [*history(), *[fail(t - 100 + i, NYC_IP) for i in range(5)], login(t, NYC_IP)]
    (d,) = run_new(resolver, events)
    assert d.severity is Severity.HIGH
    assert d.details["failures_before_success"] == 5
    assert "5 failed logins from the same source IP" in d.severity_reason
    assert len(d.evidence_event_ids) == 6  # five failures plus the success
    assert "failed login(s)" in d.description


def test_too_few_or_stale_or_later_failures_do_not_escalate(resolver: MmdbResolver) -> None:
    t = DAY * 10 - 600
    few = [*history(), *[fail(t - 100 + i, NYC_IP) for i in range(4)], login(t, NYC_IP)]
    assert run_new(resolver, few)[0].severity is Severity.LOW
    stale = [*history(), *[fail(t - 5000 + i, NYC_IP) for i in range(9)], login(t, NYC_IP)]
    assert run_new(resolver, stale)[0].severity is Severity.LOW
    after = [*history(), login(t, NYC_IP), *[fail(t + 1 + i, NYC_IP) for i in range(9)]]
    assert run_new(resolver, after)[0].severity is Severity.LOW
    other_ip = [*history(), *[fail(t - 50 + i, TOKYO_IP) for i in range(9)], login(t, NYC_IP)]
    assert run_new(resolver, other_ip)[0].severity is Severity.LOW


def test_configured_severities_are_used(resolver: MmdbResolver) -> None:
    t = DAY * 10 - 600
    out = run_new(
        resolver,
        [*history(), *[fail(t - 10 + i, NYC_IP) for i in range(2)], login(t, NYC_IP)],
        severity=Severity.MEDIUM,
        escalated_severity=Severity.CRITICAL,
        failures_before_escalation=2,
    )
    assert out[0].severity is Severity.CRITICAL


def test_lookback_covers_the_baseline_and_window() -> None:
    p = NewCountryLoginParams(baseline_days=7, window_seconds=3600)
    assert NEW.lookback(p) == timedelta(days=7, seconds=3600)
    assert NEW.requires_complete_history


# --- impossible travel -----------------------------------------------------------------------


def test_far_apart_logins_too_close_in_time_alert(resolver: MmdbResolver) -> None:
    out = run_travel(resolver, [login(0, LONDON_IP), login(3600, NYC_IP)])
    assert len(out) == 1
    d = out[0]
    assert d.rule_key == "auth.impossible_travel"
    assert d.severity is Severity.MEDIUM
    assert d.details["from_country"] == "GB"
    assert d.details["to_country"] == "US"
    assert d.details["elapsed_minutes"] == 60
    assert 5500 <= int(d.details["distance_km"]) <= 5600
    assert int(d.details["effective_distance_km"]) == int(d.details["distance_km"]) - 40
    assert int(d.details["implied_speed_kmh"]) > 900
    assert d.ips == tuple(sorted([LONDON_IP, NYC_IP]))
    assert d.first_seen == T0
    assert d.last_seen == T0 + timedelta(hours=1)
    assert len(d.evidence_event_ids) == 2
    assert "VPN" in d.description  # the explanation names the main benign cause


def test_plausible_flight_does_not_alert(resolver: MmdbResolver) -> None:
    # 5,570 km in 9 hours is ~620 km/h
    assert run_travel(resolver, [login(0, LONDON_IP), login(9 * 3600, NYC_IP)]) == []


def test_nearby_cities_do_not_alert(resolver: MmdbResolver) -> None:
    # London to Paris is ~340 km: below the minimum distance whatever the timing
    assert run_travel(resolver, [login(0, LONDON_IP), login(60, PARIS_IP)]) == []


def test_same_ip_never_alerts(resolver: MmdbResolver) -> None:
    assert run_travel(resolver, [login(0, LONDON_IP), login(60, LONDON_IP)]) == []


def test_accuracy_radius_is_subtracted(resolver: MmdbResolver) -> None:
    # London-New York is ~5,570 km; the two 20 km radii leave ~5,530 km. At 6.17 h the raw
    # speed (~903 km/h) is over 900 but the accuracy-adjusted speed (~896 km/h) is not.
    assert run_travel(resolver, [login(0, LONDON_IP), login(int(6.17 * 3600), NYC_IP)]) == []
    assert len(run_travel(resolver, [login(0, LONDON_IP), login(int(6.1 * 3600), NYC_IP)])) == 1


def test_default_accuracy_is_assumed_when_the_database_has_no_radius(
    resolver: MmdbResolver,
) -> None:
    (d,) = run_travel(
        resolver, [login(0, LONDON_IP), login(1800, NO_RADIUS_IP)], default_accuracy_km=300
    )
    assert d.details["accuracy_assumed_km"] == 20 + 300


def test_country_only_and_unlocated_logins_are_ignored(resolver: MmdbResolver) -> None:
    assert run_travel(resolver, [login(0, LONDON_IP), login(60, COUNTRY_ONLY_IP)]) == []
    assert run_travel(resolver, [login(0, LONDON_IP), login(60, "10.1.1.1")]) == []
    assert run_travel(resolver, [login(0, LONDON_IP), login(60, "1.1.1.1")]) == []


def test_pairs_beyond_the_window_are_not_compared(resolver: MmdbResolver) -> None:
    events = [login(0, LONDON_IP), login(13 * 3600, TOKYO_IP)]
    assert run_travel(resolver, events, window_seconds=43_200) == []


def test_different_accounts_are_not_compared(resolver: MmdbResolver) -> None:
    events = [login(0, LONDON_IP, "alice"), login(60, NYC_IP, "bob")]
    assert run_travel(resolver, events) == []


def test_failed_logins_are_not_travel(resolver: MmdbResolver) -> None:
    assert run_travel(resolver, [login(0, LONDON_IP), fail(60, NYC_IP)]) == []


def test_only_consecutive_logins_are_paired(resolver: MmdbResolver) -> None:
    events = [login(0, LONDON_IP), login(60, NYC_IP), login(120, LONDON_IP.replace("10", "11"))]
    out = run_travel(resolver, events)
    assert len(out) == 2  # London>New York and New York>London; not London>London
    assert len({d.entity_key for d in out}) == 2


def test_simultaneous_logins_do_not_divide_by_zero(resolver: MmdbResolver) -> None:
    out = run_travel(resolver, [login(0, LONDON_IP), login(0, TOKYO_IP)])
    assert len(out) == 1
    assert int(out[0].details["implied_speed_kmh"]) > 0


def test_failures_before_the_second_login_escalate(resolver: MmdbResolver) -> None:
    events = [
        login(0, LONDON_IP),
        *[fail(3000 + i, NYC_IP) for i in range(6)],
        login(3600, NYC_IP),
    ]
    (d,) = run_travel(resolver, events)
    assert d.severity is Severity.HIGH
    assert d.details["failures_before_success"] == 6
    assert "escalated to high" in d.severity_reason
    assert len(d.evidence_event_ids) == 8


def test_no_escalation_without_failures_and_severity_is_configurable(
    resolver: MmdbResolver,
) -> None:
    (d,) = run_travel(resolver, [login(0, LONDON_IP), login(3600, NYC_IP)], severity=Severity.LOW)
    assert d.severity is Severity.LOW


def test_results_are_deterministic(resolver: MmdbResolver) -> None:
    events = [login(0, LONDON_IP), login(3600, NYC_IP), login(7200, TOKYO_IP)]
    first = run_travel(resolver, events)
    assert [d.entity_key for d in first] == [d.entity_key for d in run_travel(resolver, events)]


def test_rules_do_not_raise_without_geo() -> None:
    plain = [login(0, LONDON_IP), login(60, NYC_IP)]  # geo never attached
    assert TRAVEL.evaluate(plain, ImpossibleTravelParams(), NOW) == []
    assert NEW.evaluate(plain, NewCountryLoginParams(), NOW) == []


def test_detections_are_well_formed(resolver: MmdbResolver) -> None:
    t = DAY * 10 - 600
    new_events = [*history(), *[fail(t - 100 + i, NYC_IP) for i in range(5)], login(t, NYC_IP)]
    travel_events = [login(0, LONDON_IP), login(3600, NYC_IP)]
    detections = [*run_new(resolver, new_events), *run_travel(resolver, travel_events)]
    assert {d.rule_key for d in detections} == {"auth.new_country_login", "auth.impossible_travel"}
    for d in detections:
        assert d.title
        assert d.description
        assert d.severity_reason
        assert d.first_seen <= d.last_seen
        assert d.count >= 1
        assert d.entity_key.startswith("user:alice|")
        assert 1 <= len(d.evidence_event_ids) <= 100
        assert all(isinstance(v, int | str) for v in d.details.values())
        # Nothing sensitive: no raw lines or coordinates are copied into the alert.
        text = d.description + repr(d.details)
        assert "51.5" not in text
        assert "-74.0" not in text
