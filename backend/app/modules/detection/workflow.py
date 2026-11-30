"""Alert investigation workflow: acknowledge, assign, transition, close, reopen, annotate.

Every change is (1) validated against the transition table, (2) applied with a compare-and-set
so concurrent analysts cannot silently overwrite each other, (3) appended to the alert's
history and (4) written to the audit log. Nothing here touches the alert's detection fields
(fingerprint, evidence, entities, counts), so deduplication behaves exactly as before.
"""

from datetime import UTC, datetime
from typing import Any

from bson import ObjectId

from app.common.context import ActionContext
from app.common.ids import parse_object_id
from app.common.pagination import MAX_LIMIT
from app.core.errors import ConflictError, NotFoundError, ValidationFailedError
from app.db.client import Document
from app.modules.activity.schemas import ActivityKind, ActivityOut, ActivityPage, NoteIn, TargetType
from app.modules.activity.service import ActivityService
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository
from app.modules.detection.schemas import (
    AlertDetail,
    AlertStatus,
    AssignRequest,
    ReopenRequest,
    StatusChange,
)
from app.modules.detection.service import AlertsService
from app.modules.detection.transitions import CLOSED_STATUSES, check_transition
from app.modules.users.service import UsersService


class AlertWorkflowService:
    def __init__(
        self,
        alerts: AlertsRepository,
        reader: AlertsService,
        users: UsersService,
        activity: ActivityService,
        audit: AuditService,
    ) -> None:
        self._alerts = alerts
        self._reader = reader
        self._users = users
        self._activity = activity
        self._audit = audit

    async def _load(self, alert_id: str) -> tuple[ObjectId, Document, AlertStatus]:
        oid = parse_object_id(alert_id)
        doc = await self._alerts.get(oid)
        if doc is None:
            raise NotFoundError
        try:
            status = AlertStatus(str(doc.get("status")))
        except ValueError:
            raise ConflictError(
                "This alert has an unrecognised status and cannot be changed."
            ) from None
        return oid, doc, status

    async def _audit_ok(
        self, ctx: ActionContext, action: AuditAction, alert_id: str, details: dict[str, Any]
    ) -> None:
        await self._audit.record(
            action,
            AuditOutcome.SUCCESS,
            actor_id=ctx.actor.id,
            actor_role=ctx.actor.role.value,
            target_type="alert",
            target_id=alert_id,
            ip=ctx.ip,
            request_id=ctx.request_id,
            details=details,
        )

    async def acknowledge(self, alert_id: str, ctx: ActionContext) -> AlertDetail:
        return await self.change_status(
            alert_id, StatusChange(status=AlertStatus.ACKNOWLEDGED), ctx
        )

    async def change_status(
        self, alert_id: str, change: StatusChange, ctx: ActionContext
    ) -> AlertDetail:
        oid, doc, current = await self._load(alert_id)
        if current in CLOSED_STATUSES:
            raise ConflictError("This alert is closed. Reopen it to continue the investigation.")
        check_transition(current, change.status)
        now = datetime.now(UTC)
        changes: Document = {"status": change.status.value, "updated_at": now}
        target = change.status
        if doc.get("acknowledged_at") is None and target is not AlertStatus.FALSE_POSITIVE:
            # Working an alert implies it has been seen; closing as false positive does not.
            changes["acknowledged_at"] = now
            changes["acknowledged_by"] = ctx.actor.username
        if target in CLOSED_STATUSES:
            assert change.resolution is not None  # noqa: S101 - enforced by StatusChange
            changes["resolution"] = {
                "reason": change.resolution.value,
                "note": change.note,
                "resolved_by": ctx.actor.username,
                "resolved_at": now,
            }
        if not await self._alerts.transition(oid, current, changes):
            raise ConflictError("The alert was changed by someone else. Reload and retry.")
        acknowledging = target is AlertStatus.ACKNOWLEDGED
        await self._activity.record(
            TargetType.ALERT,
            oid,
            ActivityKind.ACKNOWLEDGED if acknowledging else ActivityKind.STATUS_CHANGED,
            ctx.actor,
            text=change.note,
            data={
                "from": current.value,
                "to": target.value,
                **({"resolution": change.resolution.value} if change.resolution else {}),
            },
        )
        await self._audit_ok(
            ctx,
            AuditAction.ALERT_ACKNOWLEDGE if acknowledging else AuditAction.ALERT_STATUS_CHANGE,
            alert_id,
            {
                "from": current.value,
                "to": target.value,
                "resolution": change.resolution.value if change.resolution else None,
            },
        )
        return await self._reader.get_alert(alert_id)

    async def reopen(
        self, alert_id: str, request: ReopenRequest, ctx: ActionContext
    ) -> AlertDetail:
        oid, _doc, current = await self._load(alert_id)
        if current not in CLOSED_STATUSES:
            raise ConflictError("Only a closed alert can be reopened.")
        check_transition(current, AlertStatus.IN_PROGRESS)
        changes: Document = {
            "status": AlertStatus.IN_PROGRESS.value,
            "updated_at": datetime.now(UTC),
            "resolution": None,  # the closure stays in the history; the live field is cleared
        }
        if not await self._alerts.transition(oid, current, changes):
            raise ConflictError("The alert was changed by someone else. Reload and retry.")
        await self._activity.record(
            TargetType.ALERT,
            oid,
            ActivityKind.REOPENED,
            ctx.actor,
            text=request.reason,
            data={"from": current.value, "to": AlertStatus.IN_PROGRESS.value},
        )
        await self._audit_ok(ctx, AuditAction.ALERT_REOPEN, alert_id, {"from": current.value})
        return await self._reader.get_alert(alert_id)

    async def assign(
        self, alert_id: str, request: AssignRequest, ctx: ActionContext
    ) -> AlertDetail:
        oid, doc, current = await self._load(alert_id)
        if current in CLOSED_STATUSES:
            raise ConflictError("A closed alert cannot be reassigned. Reopen it first.")
        previous = doc.get("assignee_id")
        if request.assignee_id is None:
            if previous is None:
                return await self._reader.get_alert(alert_id)
            changes: Document = {"assignee_id": None, "assignee_username": None}
            kind, action = ActivityKind.UNASSIGNED, AuditAction.ALERT_UNASSIGN
            data: dict[str, Any] = {"previous": doc.get("assignee_username")}
        else:
            assignee = await self._users.get_assignable(request.assignee_id)
            if previous == assignee.id:
                return await self._reader.get_alert(alert_id)
            changes = {"assignee_id": assignee.id, "assignee_username": assignee.username}
            kind, action = ActivityKind.ASSIGNED, AuditAction.ALERT_ASSIGN
            data = {"assignee": assignee.username, "previous": doc.get("assignee_username")}
        changes["updated_at"] = datetime.now(UTC)
        expected = previous if isinstance(previous, str) else None
        if not await self._alerts.set_assignee(oid, expected, changes):
            raise ConflictError(
                "The alert was closed or reassigned by someone else. Reload and retry."
            )
        await self._activity.record(TargetType.ALERT, oid, kind, ctx.actor, data=data)
        await self._audit_ok(
            ctx, action, alert_id, {"assignee_id": request.assignee_id, "previous_id": previous}
        )
        return await self._reader.get_alert(alert_id)

    async def add_note(self, alert_id: str, note: NoteIn, ctx: ActionContext) -> ActivityOut:
        oid, _doc, _status = await self._load(alert_id)
        entry = await self._activity.record(
            TargetType.ALERT, oid, ActivityKind.NOTE, ctx.actor, text=note.text
        )
        await self._audit_ok(ctx, AuditAction.ALERT_NOTE_ADD, alert_id, {"length": len(note.text)})
        return entry

    async def history(self, alert_id: str, *, limit: int, cursor: str | None) -> ActivityPage:
        if not 1 <= limit <= MAX_LIMIT:
            raise ValidationFailedError("Invalid limit.")
        oid, _doc, _status = await self._load(alert_id)
        return await self._activity.list(TargetType.ALERT, oid, limit=limit, cursor=cursor)
