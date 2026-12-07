from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.common.pagination import DEFAULT_LIMIT, MAX_LIMIT
from app.modules.events.schemas import IpString


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"


class AuditAction(StrEnum):
    """Subset of the catalog in docs/security.md implemented so far."""

    LOGIN_SUCCESS = "auth.login.success"
    LOGIN_FAILURE = "auth.login.failure"
    LOCKOUT = "auth.lockout"
    REFRESH_SUCCESS = "auth.refresh.success"
    REFRESH_FAILURE = "auth.refresh.failure"
    REFRESH_REUSE_DETECTED = "auth.refresh.reuse_detected"
    LOGOUT = "auth.logout"
    SESSIONS_REVOKED = "auth.sessions_revoked"
    AUTHZ_DENIED = "authz.denied"
    USER_CREATE = "user.create"
    USER_UPDATE = "user.update"
    USER_ROLE_CHANGE = "user.role_change"
    USER_EMAIL_CHANGE = "user.email_change"
    USER_DEACTIVATE = "user.deactivate"
    USER_REACTIVATE = "user.reactivate"
    USER_PASSWORD_CHANGE = "user.password_change"  # noqa: S105 - action name, not a secret
    APIKEY_CREATE = "apikey.create"
    APIKEY_REVOKE = "apikey.revoke"
    APIKEY_AUTH_FAILURE = "apikey.auth.failure"
    SOURCE_CREATE = "source.create"
    SOURCE_UPDATE = "source.update"
    SOURCE_KEY_CREATE = "source.key_create"
    SOURCE_KEY_ROTATE = "source.key_rotate"
    RULE_ENABLE = "rule.enable"
    RULE_DISABLE = "rule.disable"
    RULE_PARAMS_UPDATE = "rule.params_update"
    DETECTION_RUN = "detection.run"
    ALERT_ACKNOWLEDGE = "alert.acknowledge"
    ALERT_ASSIGN = "alert.assign"
    ALERT_UNASSIGN = "alert.unassign"
    ALERT_STATUS_CHANGE = "alert.status_change"
    ALERT_REOPEN = "alert.reopen"
    ALERT_NOTE_ADD = "alert.note_add"
    ALERT_ML_FEEDBACK = "alert.ml_feedback"
    ML_RUN = "ml.run"
    ML_MODEL_REGISTER = "ml.model_register"
    ML_INTEGRITY_FAILURE = "ml.integrity_failure"
    INCIDENT_CREATE = "incident.create"
    INCIDENT_UPDATE = "incident.update"
    INCIDENT_ASSIGN = "incident.assign"
    INCIDENT_UNASSIGN = "incident.unassign"
    INCIDENT_STATUS_CHANGE = "incident.status_change"
    INCIDENT_RESOLVE = "incident.resolve"
    INCIDENT_CLOSE = "incident.close"
    INCIDENT_REOPEN = "incident.reopen"
    INCIDENT_NOTE_ADD = "incident.note_add"
    INCIDENT_ALERT_LINK = "incident.alert_link"
    INCIDENT_ALERT_UNLINK = "incident.alert_unlink"
    INCIDENT_AUTO_CREATE = "incident.auto_create"
    INCIDENT_AUTO_LINK = "incident.auto_link"
    INCIDENT_AUTO_REOPEN = "incident.auto_reopen"
    INCIDENT_CORRELATE = "incident.correlate"
    PLAYBOOK_CREATE = "playbook.create"
    PLAYBOOK_UPDATE = "playbook.update"
    RESPONSE_REQUEST = "response.request"
    RESPONSE_APPROVE = "response.approve"
    RESPONSE_REJECT = "response.reject"
    RESPONSE_CANCEL = "response.cancel"
    RESPONSE_RUN = "response.run"
    RESPONSE_FINISH = "response.finish"
    RESPONSE_RECOVER = "response.recover"
    AUDIT_READ = "audit.read"
    SYSTEM_BOOTSTRAP_ADMIN = "system.bootstrap_admin"
    SYSTEM_ADMIN_PASSWORD_RECOVERY = "system.admin_password_recovery"  # noqa: S105 - action name


ActorId = Annotated[str, Field(pattern=r"^([0-9a-f]{24}|system)$")]
# Plain identifiers, not the AuditAction enum: a record written under a since-renamed action must
# stay filterable. Every value is matched by equality, never as a pattern.
ActionFilter = Annotated[str, Field(pattern=r"^[a-z0-9_.]{1,64}$")]
TargetType = Annotated[str, Field(pattern=r"^[a-z0-9_.-]{1,32}$")]
TargetId = Annotated[str, Field(pattern=r"^[A-Za-z0-9._:-]{1,64}$")]
RequestIdFilter = Annotated[str, Field(pattern=r"^[A-Za-z0-9._-]{1,64}$")]


class AuditQuery(BaseModel):
    """Allow-listed query parameters; unknown parameters are rejected (422). No free text."""

    model_config = ConfigDict(extra="forbid")

    actor_id: ActorId | None = None
    action: ActionFilter | None = None
    outcome: AuditOutcome | None = None
    target_type: TargetType | None = None
    target_id: TargetId | None = None
    ip: IpString | None = None
    request_id: RequestIdFilter | None = None
    start: datetime | None = Field(default=None, alias="from")  # inclusive
    end: datetime | None = Field(default=None, alias="to")  # exclusive
    sort: Literal["-ts", "ts"] = "-ts"
    limit: int = Field(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT)
    cursor: str | None = Field(default=None, max_length=200)

    @model_validator(mode="after")
    def _check_range(self) -> "AuditQuery":
        for value in (self.start, self.end):
            if value is not None and value.tzinfo is None:
                msg = "'from'/'to' must include a timezone (e.g. 2026-11-29T00:00:00Z)"
                raise ValueError(msg)
        if self.start and self.end and self.start >= self.end:
            msg = "'from' must be earlier than 'to'"
            raise ValueError(msg)
        return self

    def used_filters(self) -> dict[str, str]:
        """The filters actually applied, as strings: what an ``audit.read`` record stores.

        Every value passed a strict pattern or type above, so this is bounded and contains no
        free text. Paging parameters (limit, cursor, sort) are not filters.
        """
        used: dict[str, str] = {}
        for name in ("actor_id", "action", "target_type", "target_id", "ip", "request_id"):
            value = getattr(self, name)
            if value is not None:
                used[name] = str(value)
        if self.outcome is not None:
            used["outcome"] = self.outcome.value
        if self.start is not None:
            used["from"] = self.start.isoformat()
        if self.end is not None:
            used["to"] = self.end.isoformat()
        return used


class AuditRecordOut(BaseModel):
    """One audit record. An explicit allow-list: nothing else stored ever reaches a client."""

    model_config = ConfigDict(extra="forbid")

    id: str
    ts: datetime
    actor_id: str
    actor_role: str | None = None
    action: str
    outcome: str
    target_type: str | None = None
    target_id: str | None = None
    ip: str | None = None
    request_id: str | None = None
    details: dict[str, Any]


class AuditPage(BaseModel):
    items: list[AuditRecordOut]
    next_cursor: str | None = None
