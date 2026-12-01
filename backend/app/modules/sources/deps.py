from typing import Annotated

from fastapi import Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.deps import get_database
from app.modules.api_keys.deps import get_api_keys_service
from app.modules.api_keys.repository import ApiKeysRepository
from app.modules.api_keys.service import ApiKeysService
from app.modules.audit.deps import get_audit_service
from app.modules.audit.service import AuditService
from app.modules.sources.repository import SourcesRepository
from app.modules.sources.service import SourcesService


def get_sources_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    key_service: Annotated[ApiKeysService, Depends(get_api_keys_service)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> SourcesService:
    return SourcesService(
        SourcesRepository(database), ApiKeysRepository(database), key_service, audit
    )
