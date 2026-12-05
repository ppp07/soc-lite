class CollectorError(Exception):
    """Base class. Messages must never contain secrets or log content."""


class ConfigError(CollectorError):
    """The configuration or credentials are invalid or unsafe; the collector must not start."""


class StateError(CollectorError):
    """The state directory or checkpoint is unsafe or unusable; the collector must not guess."""


class LockHeldError(StateError):
    """Another collector process holds the state directory's lock (a distinct startup failure)."""
