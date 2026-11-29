from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class IngestRequest(BaseModel):
    """Events are validated one by one in the service so one bad event doesn't sink the batch."""

    model_config = ConfigDict(extra="forbid")

    events: list[dict[str, Any]] = Field(min_length=1)


class FieldError(BaseModel):
    loc: list[str | int]
    msg: str


class IngestError(BaseModel):
    index: int
    errors: list[FieldError]


class IngestResult(BaseModel):
    accepted: int
    duplicates: int
    rejected: int
    errors: list[IngestError]
    errors_truncated: bool = False
