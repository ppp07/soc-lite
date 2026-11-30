"""Who did what, from where: the context every state-changing service call carries."""

from dataclasses import dataclass

from fastapi import Request

from app.core.deps import get_client_ip
from app.core.request_id import get_request_id
from app.modules.users.schemas import UserRecord


@dataclass(frozen=True, slots=True)
class ActionContext:
    actor: UserRecord
    ip: str | None = None
    request_id: str | None = None


def action_context(request: Request, actor: UserRecord) -> ActionContext:
    return ActionContext(actor, get_client_ip(request), get_request_id(request.scope))
