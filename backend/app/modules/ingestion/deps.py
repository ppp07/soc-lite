from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import APIKeyHeader

from app.core.config import Settings
from app.core.deps import get_app_settings
from app.core.errors import TooManyRequestsError, UnauthorizedError
from app.core.request_id import get_request_id
from app.modules.api_keys.deps import get_api_keys_service
from app.modules.api_keys.schemas import ApiKeyRecord, Scope
from app.modules.api_keys.service import ApiKeysService
from app.modules.events.deps import get_events_service
from app.modules.events.service import EventsService
from app.modules.ingestion.service import IngestionService

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


class ApiKeyUnauthorizedError(UnauthorizedError):
    challenge = "ApiKey"


async def get_ingest_principal(
    request: Request,
    presented: Annotated[str | None, Depends(_api_key_header)],
    service: Annotated[ApiKeysService, Depends(get_api_keys_service)],
) -> ApiKeyRecord:
    """Authenticate a machine client by ``X-API-Key`` (scope ``ingest:write``)."""
    ip = request.client.host if request.client else "unknown"
    limiter = request.app.state.apikey_failure_limiter
    blocked = limiter.peek(ip)
    if blocked is not None:  # too many bad keys from this address recently
        raise TooManyRequestsError("Too many failed authentication attempts.", retry_after=blocked)
    record = await service.authenticate(presented, Scope.INGEST_WRITE) if presented else None
    if record is None:
        limiter.check(ip)
        await service.record_auth_failure(ip=ip, request_id=get_request_id(request.scope))
        raise ApiKeyUnauthorizedError("A valid API key with the ingest:write scope is required.")
    return record


def get_ingestion_service(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    events: Annotated[EventsService, Depends(get_events_service)],
) -> IngestionService:
    return IngestionService(settings, events, request.app.state.ingest_limiter)
