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
    SYSTEM_BOOTSTRAP_ADMIN = "system.bootstrap_admin"
