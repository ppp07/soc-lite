from typing import Annotated

from fastapi import Depends
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.deps import get_database
from app.modules.audit.repository import AuditRepository
from app.modules.audit.service import AuditService


def get_audit_service(
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
) -> AuditService:
    return AuditService(AuditRepository(database))
