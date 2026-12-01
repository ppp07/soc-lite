from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Scope(StrEnum):
    INGEST_WRITE = "ingest:write"


MAX_ROTATION_GRACE_HOURS = 168


class ApiKeyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9 ._-]+$")
    scopes: list[Scope] = Field(default_factory=lambda: [Scope.INGEST_WRITE], min_length=1)


class ApiKeyPublic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    key_prefix: str
    scopes: list[Scope]
    created_at: datetime
    last_used_at: datetime | None = None
    revoked: bool
    source_id: str | None = None  # the registered source this key belongs to
    expires_at: datetime | None = None  # set when the key is being rotated out


class ApiKeyCreated(ApiKeyPublic):
    """Returned exactly once, at creation: the only time the full key is visible."""

    api_key: str = Field(repr=False)


class ApiKeyList(BaseModel):
    items: list[ApiKeyPublic]


class ApiKeyRecord(BaseModel):
    id: str
    name: str
    key_prefix: str
    key_hash: str = Field(repr=False)
    scopes: list[Scope]
    created_by: str
    created_at: datetime
    last_used_at: datetime | None = None
    revoked: bool = False
    source_id: str | None = None
    expires_at: datetime | None = None

    def is_expired(self, now: datetime) -> bool:
        return self.expires_at is not None and self.expires_at <= now

    def public(self) -> ApiKeyPublic:
        return ApiKeyPublic(
            id=self.id,
            name=self.name,
            key_prefix=self.key_prefix,
            scopes=self.scopes,
            created_at=self.created_at,
            last_used_at=self.last_used_at,
            revoked=self.revoked,
            source_id=self.source_id,
            expires_at=self.expires_at,
        )
