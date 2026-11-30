from enum import StrEnum


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"


class AuditAction(StrEnum):
    """Subset of the catalog in docs/security.md implemented so far."""

    LOGIN_SUCCESS = "auth.login.success"
    LOGIN_FAILURE = "auth.login.failure"
    LOCKOUT = "auth.lockout"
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
    SYSTEM_BOOTSTRAP_ADMIN = "system.bootstrap_admin"
    SYSTEM_ADMIN_PASSWORD_RECOVERY = "system.admin_password_recovery"  # noqa: S105 - action name
