from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.modules.users.schemas import UserPublic


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128, repr=False)


class TokenResponse(BaseModel):
    access_token: str = Field(repr=False)
    token_type: Literal["bearer"] = "bearer"  # noqa: S105 - token type label
    expires_in: int  # seconds
    user: UserPublic
