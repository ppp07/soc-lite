"""Security event model: validation and normalization of what the platform stores.

Everything here is attacker-influenced data (logs come from monitored systems), so it is
bounded, typed and stripped of control characters. Free-form ``metadata`` is constrained so
it cannot carry MongoDB operators or unbounded structures.
"""

import math
import unicodedata
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from ipaddress import ip_address
from typing import Annotated, Any

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
)

MAX_DESCRIPTION = 1000
MAX_RAW = 8192
MAX_META_DEPTH = 3
MAX_META_KEYS = 50
MAX_META_STRING = 1024
MAX_META_KEY = 64
MAX_FUTURE_SKEW = timedelta(minutes=5)
MIN_TIMESTAMP_YEAR = 2000
_INT64 = 2**63


class Category(StrEnum):
    AUTHENTICATION = "authentication"
    NETWORK = "network"
    WEB = "web"
    PROCESS = "process"
    FILE = "file"
    SYSTEM = "system"
    OTHER = "other"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


def strip_control_chars(value: str) -> str:
    """Replace control characters (newlines, ESC, NUL, ...) so log content can't forge lines."""
    return "".join(" " if unicodedata.category(ch) in {"Cc", "Cf"} else ch for ch in value).strip()


def _normalize_ip(value: str) -> str:
    try:
        return str(ip_address(value.strip()))
    except ValueError:
        msg = "must be a valid IPv4 or IPv6 address"
        raise ValueError(msg) from None


IpString = Annotated[str, StringConstraints(max_length=45), AfterValidator(_normalize_ip)]
AppName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]
ActionName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")]


def _check_metadata(value: Any, depth: int, counter: list[int]) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if not -_INT64 <= value < _INT64:
            msg = "integer out of range"
            raise ValueError(msg)
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            msg = "numbers must be finite"
            raise ValueError(msg)
        return value
    if isinstance(value, str):
        if len(value) > MAX_META_STRING:
            msg = f"strings must be at most {MAX_META_STRING} characters"
            raise ValueError(msg)
        return strip_control_chars(value)
    if depth >= MAX_META_DEPTH:
        msg = f"metadata may be nested at most {MAX_META_DEPTH} levels deep"
        raise ValueError(msg)
    if isinstance(value, list):
        counter[0] += len(value)
        if counter[0] > MAX_META_KEYS:
            msg = f"metadata may contain at most {MAX_META_KEYS} entries in total"
            raise ValueError(msg)
        return [_check_metadata(item, depth + 1, counter) for item in value]
    if isinstance(value, dict):
        counter[0] += len(value)
        if counter[0] > MAX_META_KEYS:
            msg = f"metadata may contain at most {MAX_META_KEYS} entries in total"
            raise ValueError(msg)
        clean: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > MAX_META_KEY:
                msg = f"metadata keys must be 1-{MAX_META_KEY} character strings"
                raise ValueError(msg)
            if key.startswith("$") or "." in key or strip_control_chars(key) != key:
                msg = "metadata keys must not start with '$' or contain '.' or control characters"
                raise ValueError(msg)
            clean[key] = _check_metadata(item, depth + 1, counter)
        return clean
    msg = "unsupported metadata value type"
    raise ValueError(msg)


class EventIn(BaseModel):
    """One event as submitted by an authorized collector."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    timestamp: datetime
    category: Category
    action: ActionName
    outcome: Outcome = Outcome.UNKNOWN
    severity: Severity
    description: str = Field(min_length=1, max_length=MAX_DESCRIPTION)
    source_ip: IpString
    destination_ip: IpString | None = None
    source_app: AppName
    metadata: dict[str, Any] = Field(default_factory=dict)
    raw: str | None = Field(default=None, max_length=MAX_RAW)
    # Optional client-chosen idempotency key: re-sending the same fingerprint from the same
    # API key is stored once.
    fingerprint: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._:-]{1,128}$")

    @field_validator("timestamp")
    @classmethod
    def _utc_and_not_future(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            msg = "timestamp must include a timezone (e.g. 2026-11-29T10:00:00Z)"
            raise ValueError(msg)
        try:
            value = value.astimezone(UTC)
        except (OverflowError, ValueError):  # offset pushes it outside datetime's range
            msg = "timestamp is out of range"
            raise ValueError(msg) from None
        if value.year < MIN_TIMESTAMP_YEAR:
            msg = "timestamp is out of range"
            raise ValueError(msg)
        if value > datetime.now(UTC) + MAX_FUTURE_SKEW:
            msg = "timestamp is in the future"
            raise ValueError(msg)
        return value

    @field_validator("description")
    @classmethod
    def _clean_description(cls, value: str) -> str:
        cleaned = strip_control_chars(value)
        if not cleaned:
            msg = "description must not be blank"
            raise ValueError(msg)
        return cleaned

    @field_validator("action", mode="before")
    @classmethod
    def _lower_action(cls, value: object) -> object:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("source_app", mode="before")
    @classmethod
    def _lower_app(cls, value: object) -> object:
        return value.strip().lower() if isinstance(value, str) else value

    @field_validator("metadata")
    @classmethod
    def _validate_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        checked: dict[str, Any] = _check_metadata(value, 0, [0])
        return checked

    @field_validator("raw")
    @classmethod
    def _clean_raw(cls, value: str | None) -> str | None:
        # Raw lines may legitimately contain tabs/newlines; drop only NUL and other controls.
        if value is None:
            return None
        return "".join(
            ch for ch in value if ch in "\n\t" or unicodedata.category(ch) not in {"Cc", "Cf"}
        )


class EventOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    timestamp: datetime
    ingested_at: datetime
    category: Category
    action: str
    outcome: Outcome
    severity: Severity
    description: str
    source_ip: str
    destination_ip: str | None = None
    source_app: str
    metadata: dict[str, Any]


class EventDetail(EventOut):
    raw: str | None = None


class EventPage(BaseModel):
    items: list[EventOut]
    next_cursor: str | None = None
