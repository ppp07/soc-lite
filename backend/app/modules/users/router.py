"""Admin-only user management. There is deliberately no public registration."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, status

from app.core.deps import get_client_ip
from app.core.request_id import get_request_id
from app.modules.auth.deps import require_role
from app.modules.users.deps import get_users_service
from app.modules.users.schemas import (
    AssigneeList,
    AssigneeOut,
    Role,
    UserCreate,
    UserList,
    UserPublic,
    UserRecord,
    UserUpdate,
)
from app.modules.users.service import UsersService

router = APIRouter(prefix="/users", tags=["users"])

AnalystUser = Annotated[UserRecord, Depends(require_role(Role.ANALYST))]
AdminUser = Annotated[UserRecord, Depends(require_role(Role.ADMIN))]
Service = Annotated[UsersService, Depends(get_users_service)]


def _ip(request: Request) -> str:
    return get_client_ip(request)


@router.get("", response_model=UserList, summary="List users")
async def list_users(_admin: AdminUser, service: Service) -> UserList:
    return UserList(items=[u.public() for u in await service.list_users()])


@router.get("/assignable", response_model=AssigneeList, summary="Users a case can be assigned to")
async def list_assignable(_analyst: AnalystUser, service: Service) -> AssigneeList:
    users = await service.list_assignable()
    return AssigneeList(
        items=[AssigneeOut(id=u.id, username=u.username, role=u.role) for u in users]
    )


@router.post(
    "", response_model=UserPublic, status_code=status.HTTP_201_CREATED, summary="Create a user"
)
async def create_user(
    data: UserCreate, request: Request, admin: AdminUser, service: Service
) -> UserPublic:
    user = await service.create_user(
        data, actor=admin, ip=_ip(request), request_id=get_request_id(request.scope)
    )
    return user.public()


@router.get("/{user_id}", response_model=UserPublic, summary="Get a user")
async def get_user(user_id: str, _admin: AdminUser, service: Service) -> UserPublic:
    return (await service.get_user(user_id)).public()


@router.patch("/{user_id}", response_model=UserPublic, summary="Update email/role/active/password")
async def update_user(
    user_id: str, data: UserUpdate, request: Request, admin: AdminUser, service: Service
) -> UserPublic:
    user = await service.update_user(
        user_id, data, actor=admin, ip=_ip(request), request_id=get_request_id(request.scope)
    )
    return user.public()
