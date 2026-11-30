from datetime import datetime
from enum import StrEnum
from typing import Annotated

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    EmailStr,
    Field,
    StringConstraints,
)

from app.core.security import MAX_PASSWORD_LENGTH


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"

    @property
    def rank(self) -> int:
        return _ROLE_RANK[self]

    def satisfies(self, minimum: "Role") -> bool:
        """Hierarchy: viewer < analyst < admin."""
        return self.rank >= minimum.rank


_ROLE_RANK = {Role.VIEWER: 1, Role.ANALYST: 2, Role.ADMIN: 3}


def _normalize_username(value: object) -> object:
    # Runs before the pattern check so "Bob " is accepted as "bob".
    return value.strip().lower() if isinstance(value, str) else value


Username = Annotated[
    str, BeforeValidator(_normalize_username), StringConstraints(pattern=r"^[a-z0-9._-]{3,32}$")
]
Password = Annotated[str, Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)]


def _lower(value: str) -> str:
    return value.strip().lower()


NormalizedEmail = Annotated[EmailStr, AfterValidator(_lower)]


class UserCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: NormalizedEmail
    username: Username
    password: Password = Field(repr=False)
    role: Role = Role.VIEWER


class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: NormalizedEmail | None = None
    role: Role | None = None
    is_active: bool | None = None
    password: Password | None = Field(default=None, repr=False)


class UserPublic(BaseModel):
    """What the API returns. The password hash never leaves the service layer."""

    model_config = ConfigDict(extra="forbid")

    id: str
    email: str
    username: str
    role: Role
    is_active: bool
    created_at: datetime
    last_login_at: datetime | None = None


class AssigneeOut(BaseModel):
    """Minimal directory entry for assignment pickers: no email, no login state."""

    model_config = ConfigDict(extra="forbid")

    id: str
    username: str
    role: Role


class AssigneeList(BaseModel):
    items: list[AssigneeOut]


class UserRecord(BaseModel):
    """Internal representation including auth state (never serialized to clients)."""

    id: str
    email: str
    username: str
    password_hash: str = Field(repr=False)
    role: Role
    is_active: bool
    failed_login_count: int = 0
    locked_until: datetime | None = None
    created_at: datetime
    last_login_at: datetime | None = None
    # Tokens issued before this instant are rejected (set on every password change).
    tokens_valid_from: datetime | None = None

    def public(self) -> UserPublic:
        return UserPublic(
            id=self.id,
            email=self.email,
            username=self.username,
            role=self.role,
            is_active=self.is_active,
            created_at=self.created_at,
            last_login_at=self.last_login_at,
        )


class UserList(BaseModel):
    items: list[UserPublic]
