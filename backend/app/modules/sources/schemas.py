"""External log-source registry models.

A *source* is the identity of something that sends events (an agent, a forwarder, a webhook
sender). ``kind`` is a descriptive label only: registering a kind does not mean SOC-Lite ships
or has tested an integration for it (see docs/integrations.md for what is verified).
"""

from datetime import datetime
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.modules.api_keys.schemas import MAX_ROTATION_GRACE_HOURS, ApiKeyPublic

SourceName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{1,62}$")]
Description = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]
AppName = Annotated[
    str, StringConstraints(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
]


class SourceKind(StrEnum):
    GENERIC_HTTP = "generic_http"
    AGENT = "agent"
    SYSLOG_FORWARDER = "syslog_forwarder"
    WEBHOOK = "webhook"
    OTHER = "other"


class SourceStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"


class SourceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: SourceName
    kind: SourceKind = SourceKind.GENERIC_HTTP
    description: Description = ""
    # When set, events whose source_app is not listed are rejected for this source.
    allowed_apps: list[AppName] = Field(default_factory=list, max_length=50)


class SourceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: Description | None = None
    status: SourceStatus | None = None
    allowed_apps: list[AppName] | None = Field(default=None, max_length=50)


class SourceStats(BaseModel):
    batches: int = 0
    accepted: int = 0
    duplicates: int = 0
    rejected: int = 0
    failed: int = 0
    rate_limited: int = 0


class SourceOut(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    kind: SourceKind
    description: str
    status: SourceStatus
    allowed_apps: list[str]
    created_by: str
    created_at: datetime
    updated_at: datetime
    last_seen_at: datetime | None = None
    last_error_at: datetime | None = None
    last_error: str | None = None  # a short code (e.g. "rejected_events"), never event content
    stats: SourceStats
    active_keys: int


class SourceDetail(SourceOut):
    keys: list[ApiKeyPublic]


class SourceList(BaseModel):
    items: list[SourceOut]


class RotateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    grace_hours: int = Field(default=24, ge=0, le=MAX_ROTATION_GRACE_HOURS)


class KeyCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[
        str, StringConstraints(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9 ._-]+$")
    ]
