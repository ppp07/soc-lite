from typing import Annotated

from fastapi import Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.deps import get_database
from app.modules.api_keys.repository import ApiKeysRepository
from app.modules.api_keys.service import ApiKeysService
from app.modules.audit.deps import get_audit_service
from app.modules.audit.service import AuditService


def get_api_keys_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> ApiKeysService:
    return ApiKeysService(ApiKeysRepository(database), audit)
