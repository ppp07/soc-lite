from typing import Annotated

from fastapi import APIRouter, Depends, Response, status

from app.modules.api_keys.schemas import ApiKeyRecord
from app.modules.ingestion.deps import get_ingest_principal, get_ingestion_service
from app.modules.ingestion.schemas import IngestRequest, IngestResult
from app.modules.ingestion.service import IngestionService

router = APIRouter(prefix="/ingest", tags=["ingestion"])


@router.post(
    "/events",
    response_model=IngestResult,
    status_code=status.HTTP_201_CREATED,
    responses={
        status.HTTP_207_MULTI_STATUS: {"model": IngestResult, "description": "Partially accepted"},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"description": "No event was valid"},
        status.HTTP_413_CONTENT_TOO_LARGE: {"description": "Body or batch too large"},
        status.HTTP_429_TOO_MANY_REQUESTS: {"description": "Rate limit exceeded"},
    },
    summary="Ingest a batch of structured security events (API key, ingest:write)",
)
async def ingest_events(
    body: IngestRequest,
    response: Response,
    principal: Annotated[ApiKeyRecord, Depends(get_ingest_principal)],
    service: Annotated[IngestionService, Depends(get_ingestion_service)],
) -> IngestResult:
    result = await service.ingest(body, principal)
    if result.rejected and result.accepted + result.duplicates == 0:
        response.status_code = status.HTTP_422_UNPROCESSABLE_CONTENT
    elif result.rejected:
        response.status_code = status.HTTP_207_MULTI_STATUS
    return result
