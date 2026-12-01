from dataclasses import dataclass
from typing import Any

from app.modules.api_keys.schemas import ApiKeyRecord


@dataclass(frozen=True, slots=True)
class IngestPrincipal:
    key: ApiKeyRecord
    source: dict[str, Any] | None  # the registered source the key is bound to, if any
