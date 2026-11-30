"""The status machines as data: every pair is either allowed or rejected, deliberately."""

import itertools

import pytest
from pydantic import ValidationError

from app.core.errors import ConflictError
from app.modules.detection import transitions as alert_t
from app.modules.detection.schemas import AlertStatus, StatusChange
from app.modules.incidents import transitions as inc_t
from app.modules.incidents.schemas import (
    IncidentCreate,
    IncidentStatus,
    IncidentStatusChange,
    IncidentUpdate,
    LinkAlertsRequest,
)

ALERT_ALLOWED = {
    ("new", "acknowledged"),
    ("new", "in_progress"),
    ("new", "resolved"),
    ("new", "false_positive"),
    ("acknowledged", "in_progress"),
    ("acknowledged", "resolved"),
    ("acknowledged", "false_positive"),
    ("in_progress", "resolved"),
    ("in_progress", "false_positive"),
    ("resolved", "in_progress"),
    ("false_positive", "in_progress"),
}
INCIDENT_ALLOWED = {
    ("open", "investigating"),
    ("open", "contained"),
    ("open", "resolved"),
    ("investigating", "contained"),
    ("investigating", "resolved"),
    ("contained", "investigating"),
    ("contained", "resolved"),
    ("resolved", "closed"),
    ("resolved", "investigating"),
    ("closed", "investigating"),
}


@pytest.mark.parametrize(("a", "b"), list(itertools.product(AlertStatus, AlertStatus)))
def test_alert_transition_table_is_exact(a: AlertStatus, b: AlertStatus) -> None:
    if (a.value, b.value) in ALERT_ALLOWED:
        alert_t.check_transition(a, b)
    else:
        with pytest.raises(ConflictError):
            alert_t.check_transition(a, b)


@pytest.mark.parametrize(("a", "b"), list(itertools.product(IncidentStatus, IncidentStatus)))
def test_incident_transition_table_is_exact(a: IncidentStatus, b: IncidentStatus) -> None:
    if (a.value, b.value) in INCIDENT_ALLOWED:
        inc_t.check_transition(a, b)
    else:
        with pytest.raises(ConflictError):
            inc_t.check_transition(a, b)


def test_incident_cannot_be_closed_without_being_resolved_first() -> None:
    for s in (IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED):
        with pytest.raises(ConflictError):
            inc_t.check_transition(s, IncidentStatus.CLOSED)


def test_alert_status_change_schema_rules() -> None:
    with pytest.raises(ValidationError):
        StatusChange(status=AlertStatus.RESOLVED)
    with pytest.raises(ValidationError):
        StatusChange.model_validate({"status": "in_progress", "resolution": "remediated"})
    StatusChange.model_validate({"status": "false_positive", "resolution": "benign_activity"})


def test_incident_status_change_schema_rules() -> None:
    with pytest.raises(ValidationError):
        IncidentStatusChange.model_validate({"status": "resolved"})
    with pytest.raises(ValidationError):
        IncidentStatusChange.model_validate(
            {"status": "resolved", "resolution": {"type": "remediated", "summary": "short"}}
        )
    with pytest.raises(ValidationError):
        IncidentStatusChange.model_validate({"status": "closed"})
    with pytest.raises(ValidationError):
        IncidentStatusChange.model_validate(
            {"status": "investigating", "resolution": {"type": "benign", "summary": "x" * 20}}
        )
    ok = IncidentStatusChange.model_validate(
        {"status": "resolved", "resolution": {"type": "remediated", "summary": "Blocked upstream"}}
    )
    assert ok.resolution is not None


def test_incident_input_schemas_reject_bad_shapes() -> None:
    dup = "a" * 24
    with pytest.raises(ValidationError):
        IncidentCreate.model_validate({"title": "Brute force", "alert_ids": [dup, dup]})
    with pytest.raises(ValidationError):
        IncidentCreate.model_validate({"title": "Brute force", "alert_ids": ["$ne"]})
    with pytest.raises(ValidationError):
        IncidentCreate.model_validate({"title": "ab"})
    with pytest.raises(ValidationError):
        IncidentCreate.model_validate({"title": "Brute force", "owner": "x"})
    with pytest.raises(ValidationError):
        IncidentUpdate.model_validate({})
    with pytest.raises(ValidationError):
        LinkAlertsRequest.model_validate({"alert_ids": []})
