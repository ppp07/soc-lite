"""Pure playbook logic: definition validation, the closed registry, the simulation boundary,
step decisions, final classification, snapshots and the status machine (ADR-0019)."""

from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import ValidationError

from app.core.errors import ConflictError
from app.modules.response import actions
from app.modules.response.actions import (
    ACTIONS,
    ActionFailed,
    ActionType,
    SimContext,
    normalize_params,
    simulate,
)
from app.modules.response.engine import (
    decide_step,
    definition_hash,
    definition_snapshot,
    final_status,
)
from app.modules.response.schemas import ExecutionStatus, PlaybookBody, StepStatus
from app.modules.response.transitions import ACTIVE, TRANSITIONS, check_transition

NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def ctx(**over: Any) -> SimContext:
    base: dict[str, Any] = {
        "execution_reference": "RSP-000001",
        "incident_reference": "INC-0001",
        "incident_title": "Brute force",
        "severity": "high",
        "status": "open",
        "assignee": "ann",
        "ips": ("203.0.113.9",),
        "users": ("root",),
        "alerts": (
            {"id": "a" * 24, "title": "T", "rule_key": "ssh_bf", "severity": "high",
             "status": "open", "first_seen": "x", "last_seen": "y"},
        ),
        "evidence_event_count": 25,
        "now": NOW,
    }  # fmt: skip
    return SimContext(**{**base, **over})


def body(**over: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "name": "Playbook one",
        "severities": ["high"],
        "steps": [{"id": "evidence", "action": "collect_evidence"}],
    }
    return {**data, **over}


# --- definition validation ---------------------------------------------------------------------
def test_a_valid_definition_normalizes_parameters() -> None:
    parsed = PlaybookBody.model_validate(body())
    assert parsed.steps[0].params == {"max_alerts": 20}
    assert parsed.requires_approval is True


@pytest.mark.parametrize(
    ("mutation", "fragment"),
    [
        ({"steps": []}, "at least 1"),
        ({"steps": [{"id": "a", "action": "rm_rf"}]}, "action"),
        ({"steps": [{"id": "Bad Id", "action": "collect_evidence"}]}, "id"),
        ({"steps": [{"id": "a", "action": "collect_evidence"}] * 2}, "duplicate step id"),
        (
            {"steps": [{"id": "a", "action": "collect_evidence", "depends_on": ["b"]},
                       {"id": "b", "action": "collect_evidence"}]},
            "not an earlier step",
        ),
        (
            {"steps": [{"id": "a", "action": "collect_evidence", "depends_on": ["a"]}]},
            "not an earlier step",
        ),
        ({"steps": [{"id": "a", "action": "collect_evidence", "params": {"x": 1}}]}, "invalid"),
        (
            {"steps": [{"id": "a", "action": "block_ip",
                        "params": {"target": "explicit", "ips": ["; rm -rf /"]}}]},
            "invalid parameters",
        ),
        ({"severities": []}, "at least 1"),
        ({"severities": ["high", "high"]}, "must not repeat"),
        ({"incident_statuses": ["closed"]}, "open, investigating or contained"),
        ({"unexpected": 1}, "Extra inputs"),
        (
            {"requires_approval": False, "steps": [{"id": "b", "action": "block_ip"}]},
            "impactful",
        ),
        (
            {"steps": [{"id": "a", "action": "collect_evidence",
                        "condition": {"type": "severity_at_least"}}]},
            "severity is required",
        ),
        (
            {"steps": [{"id": "a", "action": "collect_evidence",
                        "condition": {"type": "has_ips", "value": "high"}}]},
            "not allowed",
        ),
    ],
)  # fmt: skip
def test_invalid_definitions_are_rejected(mutation: dict[str, Any], fragment: str) -> None:
    with pytest.raises(ValidationError) as caught:
        PlaybookBody.model_validate(body(**mutation))
    assert fragment in str(caught.value)


def test_a_read_only_playbook_may_skip_approval() -> None:
    parsed = PlaybookBody.model_validate(body(requires_approval=False))
    assert parsed.requires_approval is False


def test_step_count_is_bounded() -> None:
    steps = [{"id": f"s{i}", "action": "collect_evidence"} for i in range(21)]
    with pytest.raises(ValidationError):
        PlaybookBody.model_validate(body(steps=steps))


# --- the closed registry and the simulation boundary -------------------------------------------
def test_the_registry_is_closed_and_complete() -> None:
    assert {a.value for a in ActionType} == {
        "block_ip", "disable_account", "isolate_endpoint", "collect_evidence", "notify_analyst",
    }  # fmt: skip
    assert set(ACTIONS) == set(ActionType)
    assert {t for t, s in ACTIONS.items() if s.impactful} == {
        ActionType.BLOCK_IP, ActionType.DISABLE_ACCOUNT, ActionType.ISOLATE_ENDPOINT,
    }  # fmt: skip


@pytest.mark.parametrize("action", list(ActionType))
def test_every_result_states_it_is_a_simulation(action: ActionType) -> None:
    result = simulate(action, normalize_params(action, {}), ctx())
    assert result["simulated"] is True
    assert result["real_world_effect"] == "none"
    assert result["action"] == action.value
    assert "summary" in result


def test_a_handler_cannot_override_the_simulation_markers(monkeypatch: pytest.MonkeyPatch) -> None:
    spec = ACTIONS[ActionType.COLLECT_EVIDENCE]
    lying = type(spec)(
        spec.type, spec.label, spec.description, spec.params_model,
        lambda _p, _c: {"simulated": False, "summary": "x"}, False,
    )  # fmt: skip
    monkeypatch.setitem(ACTIONS, ActionType.COLLECT_EVIDENCE, lying)
    with pytest.raises(ActionFailed):
        simulate(ActionType.COLLECT_EVIDENCE, {"max_alerts": 5}, ctx())


def test_block_ip_refuses_protected_addresses_and_reports_them() -> None:
    result = simulate(
        ActionType.BLOCK_IP,
        normalize_params(
            ActionType.BLOCK_IP,
            {"target": "explicit", "ips": ["127.0.0.1", "10.1.2.3", "203.0.113.9"]},
        ),
        ctx(),
    )
    outcomes = {e["ip"]: e["outcome"] for e in result["entries"]}
    assert outcomes["127.0.0.1"] == "not_blockable"
    assert outcomes["10.1.2.3"] == "not_blockable"
    assert outcomes["203.0.113.9"] == "would_block"


def test_actions_without_targets_fail_instead_of_pretending() -> None:
    for action in (ActionType.BLOCK_IP, ActionType.DISABLE_ACCOUNT, ActionType.ISOLATE_ENDPOINT):
        with pytest.raises(ActionFailed):
            simulate(action, normalize_params(action, {}), ctx(ips=(), users=()))


@pytest.mark.parametrize(
    ("action", "params"),
    [
        (ActionType.BLOCK_IP, {"target": "explicit", "ips": ["$(id)"]}),
        (ActionType.BLOCK_IP, {"target": "explicit", "ips": ["1.2.3.4; reboot"]}),
        (ActionType.DISABLE_ACCOUNT, {"target": "explicit", "accounts": ["root; id"]}),
        (ActionType.ISOLATE_ENDPOINT, {"target": "explicit", "hosts": ["host`id`"]}),
        (ActionType.NOTIFY_ANALYST, {"note": "line\x00break"}),
        (ActionType.NOTIFY_ANALYST, {"command": "ls"}),
        (ActionType.COLLECT_EVIDENCE, {"path": "/etc/passwd"}),
    ],
)
def test_parameters_that_look_like_commands_are_rejected(
    action: ActionType, params: dict[str, Any]
) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - pydantic ValidationError is a ValueError
        normalize_params(action, params)


def test_a_note_is_data_never_interpreted() -> None:
    note = "$(rm -rf /) `id` ${HOME} <script>alert(1)</script>"
    result = simulate(
        ActionType.NOTIFY_ANALYST,
        normalize_params(ActionType.NOTIFY_ANALYST, {"note": note}),
        ctx(),
    )
    assert note in result["message"]
    assert result["delivered"] is False
    assert "No message was sent" in result["summary"]


def test_the_module_defines_no_way_to_register_or_run_other_code() -> None:
    public = {n for n in dir(actions) if not n.startswith("_")}
    assert not {n for n in public if "exec" in n.lower() or "shell" in n.lower()}


# --- step decisions and final status -----------------------------------------------------------
def test_a_step_runs_when_dependencies_completed_and_the_condition_holds() -> None:
    step = {"id": "b", "depends_on": ["a"], "condition": {"type": "has_ips"}}
    assert decide_step(step, {"a": StepStatus.COMPLETED}, ctx()) == (True, None)


@pytest.mark.parametrize(
    "dep_status", [StepStatus.FAILED, StepStatus.SKIPPED, StepStatus.CANCELLED]
)
def test_a_step_is_skipped_when_a_dependency_did_not_complete(dep_status: StepStatus) -> None:
    run, reason = decide_step({"id": "b", "depends_on": ["a"]}, {"a": dep_status}, ctx())
    assert (run, reason) == (False, "dependency_not_met:a")


@pytest.mark.parametrize(
    ("condition", "context", "run"),
    [
        ({"type": "has_ips"}, {"ips": ()}, False),
        ({"type": "has_ips"}, {}, True),
        ({"type": "has_users"}, {"users": ()}, False),
        ({"type": "severity_at_least", "value": "critical"}, {"severity": "high"}, False),
        ({"type": "severity_at_least", "value": "high"}, {"severity": "critical"}, True),
        ({"type": "severity_at_least", "value": "high"}, {"severity": "high"}, True),
    ],
)
def test_conditions(condition: dict[str, Any], context: dict[str, Any], run: bool) -> None:
    assert decide_step({"id": "x", "condition": condition}, {}, ctx(**context))[0] is run


def test_decisions_are_deterministic() -> None:
    step = {"id": "b", "depends_on": ["a"], "condition": {"type": "has_users"}}
    results = {decide_step(step, {"a": StepStatus.COMPLETED}, ctx()) for _ in range(5)}
    assert len(results) == 1


@pytest.mark.parametrize(
    ("steps", "cancelled", "expected"),
    [
        ([StepStatus.COMPLETED, StepStatus.COMPLETED], False, ExecutionStatus.COMPLETED),
        ([StepStatus.COMPLETED, StepStatus.SKIPPED], False, ExecutionStatus.COMPLETED),
        ([StepStatus.COMPLETED, StepStatus.FAILED], False, ExecutionStatus.PARTIALLY_COMPLETED),
        ([StepStatus.FAILED, StepStatus.SKIPPED], False, ExecutionStatus.FAILED),
        ([StepStatus.COMPLETED, StepStatus.CANCELLED], True, ExecutionStatus.CANCELLED),
        ([StepStatus.SKIPPED], False, ExecutionStatus.COMPLETED),
    ],
)
def test_final_status(steps: list[StepStatus], cancelled: bool, expected: ExecutionStatus) -> None:
    assert final_status(steps, cancelled=cancelled) is expected


# --- snapshots ---------------------------------------------------------------------------------
def test_snapshot_is_a_deep_copy_and_hash_ignores_key_order() -> None:
    data = PlaybookBody.model_validate(body()).model_dump(mode="json")
    snap = definition_snapshot(data)
    data["steps"][0]["id"] = "changed"
    assert snap["steps"][0]["id"] == "evidence"
    reordered = dict(reversed(list(snap.items())))
    assert definition_hash(snap) == definition_hash(reordered)
    snap["name"] = "Other"
    assert definition_hash(snap) != definition_hash(reordered)


# --- status machine ----------------------------------------------------------------------------
def test_terminal_states_never_change() -> None:
    for status in (
        ExecutionStatus.COMPLETED, ExecutionStatus.PARTIALLY_COMPLETED, ExecutionStatus.FAILED,
        ExecutionStatus.REJECTED, ExecutionStatus.CANCELLED,
    ):  # fmt: skip
        assert TRANSITIONS[status] == frozenset()
        assert status not in ACTIVE


@pytest.mark.parametrize(
    ("current", "target"),
    [
        (ExecutionStatus.PENDING_APPROVAL, ExecutionStatus.RUNNING),  # cannot skip approval
        (ExecutionStatus.PENDING_APPROVAL, ExecutionStatus.COMPLETED),
        (ExecutionStatus.REJECTED, ExecutionStatus.APPROVED),
        (ExecutionStatus.COMPLETED, ExecutionStatus.RUNNING),
        (ExecutionStatus.APPROVED, ExecutionStatus.REJECTED),
        (ExecutionStatus.RUNNING, ExecutionStatus.APPROVED),
    ],
)
def test_invalid_transitions_raise(current: ExecutionStatus, target: ExecutionStatus) -> None:
    with pytest.raises(ConflictError):
        check_transition(current, target)


def test_every_status_has_a_transition_entry() -> None:
    assert set(TRANSITIONS) == set(ExecutionStatus)
