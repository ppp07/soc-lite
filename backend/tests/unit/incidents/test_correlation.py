"""The correlation planner: pure and deterministic. Simulated alerts only."""

import itertools
import random
from datetime import UTC, datetime, timedelta

from app.modules.events.schemas import Severity
from app.modules.incidents.correlation import (
    AlertFacts,
    CorrelationConfig,
    IncidentFacts,
    plan_correlation,
    shared_signals,
)
from app.modules.incidents.schemas import IncidentStatus

T0 = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
NOW = T0 + timedelta(hours=2)
CFG = CorrelationConfig()
_ids = itertools.count(1)


def alert(
    at: float = 0,
    *,
    ips: tuple[str, ...] = ("198.51.100.7",),
    users: tuple[str, ...] = (),
    sev: Severity = Severity.MEDIUM,
    rule: str = "auth.brute_force",
    length: float = 60,
    id_: str | None = None,
) -> AlertFacts:
    start = T0 + timedelta(seconds=at)
    return AlertFacts(
        id=id_ or f"{next(_ids):024x}",
        rule_key=rule,
        rule_name=rule,
        severity=sev,
        first_seen=start,
        last_seen=start + timedelta(seconds=length),
        ips=frozenset(ips),
        users=frozenset(users),
    )


def incident(
    ref: str = "INC-0001",
    *,
    status: IncidentStatus = IncidentStatus.INVESTIGATING,
    auto: bool = True,
    ips: tuple[str, ...] = ("198.51.100.7",),
    users: tuple[str, ...] = (),
    last: float = 0,
    resolved_ago: float | None = None,
) -> IncidentFacts:
    return IncidentFacts(
        id=f"i{ref}",
        reference=ref,
        status=status,
        auto=auto,
        ips=frozenset(ips),
        users=frozenset(users),
        first_alert_at=T0 - timedelta(minutes=10),
        last_alert_at=T0 + timedelta(seconds=last),
        resolved_at=NOW - timedelta(seconds=resolved_ago) if resolved_ago is not None else None,
    )


def ids(group: list[AlertFacts]) -> set[str]:
    return {a.id for a in group}


# --- signals ----------------------------------------------------------------------------------


def test_shared_ip_and_non_generic_account_are_signals() -> None:
    sig = shared_signals(
        frozenset({"198.51.100.7", "198.51.100.8"}),
        frozenset({"alice", "root"}),
        frozenset({"198.51.100.7"}),
        frozenset({"alice", "root"}),
        CFG.generic_accounts,
    )
    assert sig == (("source_ip", "198.51.100.7"), ("account", "alice"))  # root is not a signal


def test_loopback_and_invalid_addresses_are_not_signals() -> None:
    assert (
        shared_signals(
            frozenset({"127.0.0.1", "0.0.0.0", "nonsense"}),  # noqa: S104
            frozenset(),
            frozenset({"127.0.0.1", "0.0.0.0", "nonsense"}),  # noqa: S104
            frozenset(),
            CFG.generic_accounts,
        )
        == ()
    )


# --- new incidents ----------------------------------------------------------------------------


def test_two_related_core_alerts_make_one_incident_with_reasons() -> None:
    a = alert(0, rule="auth.brute_force")
    b = alert(600, rule="auth.success_after_failures", users=("alice",))
    plan = plan_correlation([b, a], [], NOW, CFG)  # input order is irrelevant
    [group] = plan.new_groups
    assert [x.id for x in group.alerts] == [a.id, b.id]
    assert group.reasons[a.id].role == "seed"
    assert group.reasons[b.id].matched == a.id
    assert group.reasons[b.id].signals == (("source_ip", "198.51.100.7"),)
    assert plan.attachments == []


def test_time_proximity_alone_never_groups() -> None:
    plan = plan_correlation(
        [alert(0, ips=("198.51.100.1",)), alert(10, ips=("198.51.100.2",))], [], NOW, CFG
    )
    assert plan.new_groups == []
    assert plan.unmatched == 2


def test_shared_entity_alone_does_not_group_beyond_the_window() -> None:
    far = alert(0, length=10), alert(3600 + 11)  # 3601 s gap
    assert plan_correlation(list(far), [], NOW, CFG).new_groups == []
    near = alert(0, length=10), alert(3600 + 10)  # exactly 3600 s gap
    assert len(plan_correlation(list(near), [], NOW, CFG).new_groups) == 1


def test_overlapping_ranges_have_zero_gap() -> None:
    plan = plan_correlation([alert(0, length=7200), alert(3600)], [], NOW, CFG)
    assert len(plan.new_groups) == 1


def test_window_is_configurable() -> None:
    cfg = CorrelationConfig(window=timedelta(minutes=1))
    assert plan_correlation([alert(0, length=0), alert(120)], [], NOW, cfg).new_groups == []
    cfg = CorrelationConfig(window=timedelta(hours=3))
    assert len(plan_correlation([alert(0, length=0), alert(7200)], [], NOW, cfg).new_groups) == 1


def test_generic_account_does_not_link_unrelated_attackers() -> None:
    a = alert(0, ips=("198.51.100.1",), users=("root",))
    b = alert(60, ips=("198.51.100.2",), users=("root",))
    assert plan_correlation([a, b], [], NOW, CFG).new_groups == []


def test_shared_real_account_links_different_ips() -> None:
    a = alert(0, ips=("198.51.100.1",), users=("alice",), rule="auth.distributed_brute_force")
    b = alert(60, ips=("198.51.100.2",), users=("alice",), rule="auth.impossible_travel")
    [group] = plan_correlation([a, b], [], NOW, CFG).new_groups
    assert group.reasons[b.id].signals == (("account", "alice"),)


def test_a_single_high_alert_starts_an_incident_but_a_single_medium_does_not() -> None:
    assert len(plan_correlation([alert(sev=Severity.HIGH)], [], NOW, CFG).new_groups) == 1
    assert plan_correlation([alert(sev=Severity.MEDIUM)], [], NOW, CFG).new_groups == []


def test_thresholds_are_configurable() -> None:
    cfg = CorrelationConfig(min_alerts=3, solo_min_severity=Severity.CRITICAL)
    two = [alert(0), alert(60)]
    assert plan_correlation(two, [], NOW, cfg).new_groups == []
    assert len(plan_correlation([*two, alert(120)], [], NOW, cfg).new_groups) == 1


def test_weak_and_low_alerts_never_start_or_bridge_an_incident() -> None:
    weak = [
        alert(0, rule="events.high_volume", sev=Severity.HIGH),
        alert(10, rule="ml.anomaly", sev=Severity.HIGH),
        alert(20, sev=Severity.LOW),
    ]
    assert plan_correlation(weak, [], NOW, CFG).new_groups == []


def test_supporting_alerts_join_a_group_with_core_evidence_only() -> None:
    core = [alert(0, sev=Severity.HIGH), alert(60)]
    support = alert(120, rule="auth.repeated_failed_login", sev=Severity.LOW)
    stray = alert(120, ips=("198.51.100.99",), rule="events.high_volume")
    [group] = plan_correlation([*core, support, stray], [], NOW, CFG).new_groups
    assert ids(group.alerts) == {core[0].id, core[1].id, support.id}
    assert group.reasons[support.id].role == "supporting"


def test_supporting_alerts_do_not_count_toward_the_threshold() -> None:
    one_core = alert(0)
    supports = [alert(i * 10, rule="events.high_volume") for i in range(1, 6)]
    assert plan_correlation([one_core, *supports], [], NOW, CFG).new_groups == []


def test_chains_group_transitively_with_the_pulling_alert_named() -> None:
    a = alert(0, ips=("198.51.100.1",), users=("alice",))
    b = alert(1800, ips=("198.51.100.2",), users=("alice",))
    c = alert(3600, ips=("198.51.100.2",))
    [group] = plan_correlation([c, b, a], [], NOW, CFG).new_groups
    assert [x.id for x in group.alerts] == [a.id, b.id, c.id]
    assert group.reasons[b.id].matched == a.id
    assert group.reasons[c.id].matched == b.id


def test_two_separate_clusters_make_two_incidents() -> None:
    a = [alert(0), alert(60)]
    b = [alert(0, ips=("203.0.113.5",)), alert(60, ips=("203.0.113.5",))]
    plan = plan_correlation([*a, *b], [], NOW, CFG)
    assert sorted(len(g.alerts) for g in plan.new_groups) == [2, 2]
    assert not ids(plan.new_groups[0].alerts) & ids(plan.new_groups[1].alerts)


def test_a_component_is_capped_and_the_rest_waits_for_the_next_run() -> None:
    many = [alert(i, length=0) for i in range(520)]
    [group] = plan_correlation(many, [], NOW, CFG).new_groups
    assert len(group.alerts) == 500


# --- existing incidents -----------------------------------------------------------------------


def test_a_matching_alert_joins_an_open_auto_incident() -> None:
    inc = incident()
    a = alert(300)
    plan = plan_correlation([a], [inc], NOW, CFG)
    assert plan.new_groups == []
    [att] = plan.attachments
    assert att.incident.reference == "INC-0001"
    assert att.alerts == [a]
    assert not att.reopen
    assert att.reasons[a.id].matched == "INC-0001"
    assert att.reasons[a.id].role == "attached"


def test_manual_incidents_never_receive_automatic_alerts() -> None:
    plan = plan_correlation([alert(300, sev=Severity.HIGH)], [incident(auto=False)], NOW, CFG)
    assert plan.attachments == []
    assert len(plan.new_groups) == 1


def test_alert_outside_the_window_of_an_incident_does_not_join() -> None:
    plan = plan_correlation([alert(7200, sev=Severity.HIGH)], [incident(last=0)], NOW, CFG)
    assert plan.attachments == []


def test_the_most_recent_matching_incident_wins_with_a_reference_tiebreak() -> None:
    older = incident("INC-0001", last=0)
    newer = incident("INC-0002", last=100)
    [att] = plan_correlation([alert(200)], [older, newer], NOW, CFG).attachments
    assert att.incident.reference == "INC-0002"
    tie_a, tie_b = incident("INC-0005", last=50), incident("INC-0004", last=50)
    [att] = plan_correlation([alert(200)], [tie_a, tie_b], NOW, CFG).attachments
    assert att.incident.reference == "INC-0005"  # deterministic whatever the input order
    [att] = plan_correlation([alert(200)], [tie_b, tie_a], NOW, CFG).attachments
    assert att.incident.reference == "INC-0005"


def test_a_recently_resolved_incident_is_reopened_by_a_core_alert() -> None:
    inc = incident(status=IncidentStatus.RESOLVED, resolved_ago=3600)
    [att] = plan_correlation([alert(300)], [inc], NOW, CFG).attachments
    assert att.reopen


def test_a_weak_alert_never_reopens_a_resolved_incident() -> None:
    inc = incident(status=IncidentStatus.RESOLVED, resolved_ago=3600)
    plan = plan_correlation([alert(300, rule="events.high_volume")], [inc], NOW, CFG)
    assert plan.attachments == []


def test_a_long_resolved_incident_is_not_reopened_a_new_one_follows_it() -> None:
    inc = incident(status=IncidentStatus.RESOLVED, resolved_ago=3 * 86_400)
    plan = plan_correlation([alert(300, sev=Severity.HIGH)], [inc], NOW, CFG)
    assert plan.attachments == []
    [group] = plan.new_groups
    assert group.related_reference == "INC-0001"


def test_reopening_can_be_disabled() -> None:
    inc = incident(status=IncidentStatus.RESOLVED, resolved_ago=60)
    cfg = CorrelationConfig(reopen_window=timedelta(0))
    plan = plan_correlation([alert(300, sev=Severity.HIGH)], [inc], NOW, cfg)
    assert plan.attachments == []
    assert plan.new_groups[0].related_reference == "INC-0001"


def test_a_closed_incident_is_never_touched_a_new_one_references_it() -> None:
    inc = incident(status=IncidentStatus.CLOSED, resolved_ago=10)
    plan = plan_correlation([alert(300, sev=Severity.HIGH)], [inc], NOW, CFG)
    assert plan.attachments == []
    assert plan.new_groups[0].related_reference == "INC-0001"


def test_an_unrelated_closed_incident_is_not_referenced() -> None:
    inc = incident(status=IncidentStatus.CLOSED, ips=("203.0.113.1",))
    [group] = plan_correlation([alert(sev=Severity.HIGH)], [inc], NOW, CFG).new_groups
    assert group.related_reference is None


# --- determinism ------------------------------------------------------------------------------


def test_the_plan_does_not_depend_on_input_order() -> None:
    alerts = [
        alert(i * 100, ips=(f"198.51.100.{i % 3}",), users=("alice",) if i % 4 == 0 else ())
        for i in range(30)
    ]

    def shape(items: list[AlertFacts]) -> list[tuple[list[str], dict[str, str | None]]]:
        plan = plan_correlation(items, [], NOW, CFG)
        return [
            ([a.id for a in g.alerts], {k: v.matched for k, v in sorted(g.reasons.items())})
            for g in plan.new_groups
        ]

    baseline = shape(alerts)
    rng = random.Random(7)  # noqa: S311 - a fixed shuffle, not security
    for _ in range(5):
        shuffled = alerts[:]
        rng.shuffle(shuffled)
        assert shape(shuffled) == baseline


def test_a_planned_alert_is_in_exactly_one_place() -> None:
    inc = incident()
    alerts = [
        alert(i * 30, sev=Severity.HIGH if i % 5 == 0 else Severity.MEDIUM) for i in range(20)
    ]
    alerts += [alert(i * 30, ips=("203.0.113.9",)) for i in range(5)]
    plan = plan_correlation(alerts, [inc], NOW, CFG)
    placed = [a.id for att in plan.attachments for a in att.alerts]
    placed += [a.id for g in plan.new_groups for a in g.alerts]
    assert len(placed) == len(set(placed))
