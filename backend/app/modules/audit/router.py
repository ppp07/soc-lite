"""Audit log retrieval: administrators only, read-only, keyset-paginated (ADR-0016)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from app.core.deps import get_client_ip
from app.core.request_id import get_request_id
from app.modules.audit.deps import get_audit_service
from app.modules.audit.schemas import AuditPage, AuditQuery
from app.modules.audit.service import AuditService
from app.modules.auth.deps import require_role
from app.modules.users.schemas import Role, UserRecord

router = APIRouter(prefix="/audit", tags=["audit"])

Admin = Annotated[UserRecord, Depends(require_role(Role.ADMIN))]
Service = Annotated[AuditService, Depends(get_audit_service)]


@router.get("", response_model=AuditPage, summary="Search the audit log (admin; read-only)")
async def list_audit(
    query: Annotated[AuditQuery, Query()], request: Request, admin: Admin, service: Service
) -> AuditPage:
    page = await service.search(query)
    if query.cursor is None:  # a follow-up page is the same access, not a new one
        await service.record_read(
            query,
            returned=len(page.items),
            actor_id=admin.id,
            actor_role=admin.role.value,
            ip=get_client_ip(request),
            request_id=get_request_id(request.scope),
        )
    return page
