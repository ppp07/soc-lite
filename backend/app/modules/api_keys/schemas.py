from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Scope(StrEnum):
    INGEST_WRITE = "ingest:write"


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

    def public(self) -> ApiKeyPublic:
        return ApiKeyPublic(
            id=self.id,
            name=self.name,
            key_prefix=self.key_prefix,
            scopes=self.scopes,
            created_at=self.created_at,
            last_used_at=self.last_used_at,
            revoked=self.revoked,
        )
