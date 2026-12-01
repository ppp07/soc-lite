from typing import Annotated

from fastapi import Depends, Request
from pymongo.asynchronous.database import AsyncDatabase

from app.db.client import Document
from app.db.deps import get_database
from app.modules.audit.deps import get_audit_service
from app.modules.audit.service import AuditService
from app.modules.auth.refresh_repository import RefreshTokensRepository
from app.modules.users.repository import UsersRepository
from app.modules.users.service import UsersService


def get_users_service(
    request: Request,
    database: Annotated[AsyncDatabase[Document], Depends(get_database)],
    audit: Annotated[AuditService, Depends(get_audit_service)],
) -> UsersService:
    return UsersService(
        UsersRepository(database),
        audit,
        request.app.state.admin_lock,
        sessions=RefreshTokensRepository(database),
    )
