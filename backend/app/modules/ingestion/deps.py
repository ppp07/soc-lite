from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.security import APIKeyHeader
from pymongo.asynchronous.database import AsyncDatabase

from app.common.ids import parse_object_id
from app.core.config import Settings
from app.core.deps import get_app_settings, get_client_ip, get_rate_limit_key
from app.core.errors import TooManyRequestsError, UnauthorizedError
from app.core.request_id import get_request_id
from app.db.client import Document
from app.db.deps import get_database
from app.modules.api_keys.deps import get_api_keys_service
from app.modules.api_keys.schemas import Scope
from app.modules.api_keys.service import ApiKeysService
from app.modules.events.deps import get_events_service
from app.modules.events.service import EventsService
from app.modules.ingestion.principal import IngestPrincipal
from app.modules.ingestion.service import IngestionService
from app.modules.sources.repository import SourcesRepository
from app.modules.sources.schemas import SourceStatus

_api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


class ApiKeyUnauthorizedError(UnauthorizedError):
    challenge = "ApiKey"


async def get_ingest_principal(
    request: Request,
    presented: Annotated[str | None, Depends(_api_key_header)],
    service: Annotated[ApiKeysService, Depends(get_api_keys_service)],
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> IngestPrincipal:
    """Authenticate a machine client by ``X-API-Key`` (scope ``ingest:write``).

    A key bound to a registered source is only valid while that source is active. A disabled
    source looks exactly like a bad key to the caller (the reason is audited, not disclosed).
    """
    ip = get_client_ip(request)  # audit: the full address
    bucket = get_rate_limit_key(request)  # throttle: IPv4 address or IPv6 /64
    limiter = request.app.state.apikey_failure_limiter
    # Valid keys are never throttled by other clients' failures: authenticate first, and
    # only throttle callers that present a bad key.
    record = await service.authenticate(presented, Scope.INGEST_WRITE) if presented else None
    source: dict[str, Any] | None = None
    reason: str | None = None
    if record is not None and record.source_id is not None:
        source = await SourcesRepository(database).get(parse_object_id(record.source_id))
        if source is None or source["status"] != SourceStatus.ACTIVE.value:
            record, reason = None, "source_disabled"
    if record is None:
        blocked = limiter.peek(bucket)
        if blocked is not None:
            raise TooManyRequestsError(
                "Too many failed authentication attempts.", retry_after=blocked
            )
        limiter.check(bucket)
        await service.record_auth_failure(
            ip=ip, request_id=get_request_id(request.scope), reason=reason
        )
        raise ApiKeyUnauthorizedError("A valid API key with the ingest:write scope is required.")
    return IngestPrincipal(record, source)


def get_ingestion_service(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    events: Annotated[EventsService, Depends(get_events_service)],
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> IngestionService:
    return IngestionService(
        settings, events, request.app.state.ingest_limiter, SourcesRepository(database)
    )
