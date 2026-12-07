"""Incident lifecycle. Alerts and incidents are separate records: an incident references its
alerts through ``incident_alerts`` and never edits them, so resolving or closing an incident
leaves every alert (status, evidence, history) exactly as it was.
"""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from functools import partial
from typing import Any

import anyio
import structlog
from bson import ObjectId

from app.common.context import ActionContext
from app.common.ids import parse_object_id
from app.common.pagination import MAX_LIMIT, decode_cursor, encode_cursor
from app.core.errors import (
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    ValidationFailedError,
)
from app.db.client import Document
from app.modules.activity.schemas import ActivityKind, ActivityOut, ActivityPage, NoteIn, TargetType
from app.modules.activity.service import ActivityService
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.detection.service import AlertsService
from app.modules.events.schemas import Severity
from app.modules.incidents.exclusions import CorrelationExclusions
from app.modules.incidents.links import IncidentLinks
from app.modules.incidents.repository import IncidentFilter, IncidentsRepository
from app.modules.incidents.schemas import (
    MAX_ALERTS_PER_INCIDENT,
    AlertCorrelation,
    AssignRequest,
    IncidentCreate,
    IncidentDetail,
    IncidentOut,
    IncidentPage,
    IncidentStatus,
    IncidentStatusChange,
    IncidentUpdate,
    LinkAlertsRequest,
    Priority,
)
from app.modules.incidents.transitions import REOPEN_EDGES, check_transition
from app.modules.users.schemas import Role
from app.modules.users.service import UsersService

_logger = structlog.get_logger(__name__)

DEFAULT_PRIORITY = {
    Severity.CRITICAL: Priority.P1,
    Severity.HIGH: Priority.P2,
    Severity.MEDIUM: Priority.P3,
    Severity.LOW: Priority.P4,
    Severity.INFO: Priority.P4,
}


def _public(doc: Document, alert_count: int) -> Document:
    assignee_id, assignee_name = doc.get("assignee_id"), doc.get("assignee_username")
    fields = (
        "title", "description", "severity", "priority", "status", "created_by",
        "created_at", "updated_at", "resolved_at", "closed_at", "resolution", "closure",
        "reference",
    )  # fmt: skip
    return {
        "id": str(doc["_id"]),
        **{f: doc.get(f) for f in fields},
        "alert_count": alert_count,
        "origin": "auto" if doc.get("origin") == "auto" else "manual",
        "entities": doc.get("entities") if isinstance(doc.get("entities"), dict) else {},
        "first_alert_at": doc.get("first_alert_at"),
        "last_alert_at": doc.get("last_alert_at"),
        "related_reference": doc.get("related_reference"),
        "assignee": (
            {"id": assignee_id, "username": assignee_name}
            if isinstance(assignee_id, str) and isinstance(assignee_name, str)
            else None
        ),
    }


def _correlation(alert_id: str, link: Document) -> AlertCorrelation:
    stored = link.get("correlation")
    info = stored if isinstance(stored, dict) else {}
    signals = info.get("signals")
    return AlertCorrelation.model_validate(
        {
            "alert_id": alert_id,
            "method": "auto" if link.get("method") == "auto" else "manual",
            "role": info.get("role") if isinstance(info.get("role"), str) else "manual",
            "matched": info.get("matched"),
            "signals": signals if isinstance(signals, list) else [],
            "gap_seconds": info.get("gap_seconds"),
            "linked_at": link.get("linked_at"),
        }
    )


class IncidentsService:
    def __init__(
        self,
        incidents: IncidentsRepository,
        links: IncidentLinks,
        alerts: AlertsService,
        users: UsersService,
        activity: ActivityService,
        audit: AuditService,
        exclusions: CorrelationExclusions | None = None,
    ) -> None:
        self._exclusions = exclusions
        self._incidents = incidents
        self._links = links
        self._alerts = alerts
        self._users = users
        self._activity = activity
        self._audit = audit

    # --- helpers --------------------------------------------------------------------------
    async def _load(self, incident_id: str) -> tuple[ObjectId, Document, IncidentStatus]:
        oid = parse_object_id(incident_id)
        doc = await self._incidents.get(oid)
        if doc is None:
            raise NotFoundError
        try:
            status = IncidentStatus(str(doc.get("status")))
        except ValueError:
            raise ConflictError("This incident has an unrecognised status.") from None
        return oid, doc, status

    async def _audit_ok(
        self, ctx: ActionContext, action: AuditAction, incident_id: str, details: dict[str, Any]
    ) -> None:
        await self._audit.record(
            action,
            AuditOutcome.SUCCESS,
            actor_id=ctx.actor.id,
            actor_role=ctx.actor.role.value,
            target_type="incident",
            target_id=incident_id,
            ip=ctx.ip,
            request_id=ctx.request_id,
            details=details,
        )

    async def _out(self, doc: Document) -> IncidentOut:
        oid = doc["_id"]
        assert isinstance(oid, ObjectId)  # noqa: S101
        counts = await self._links.counts([oid])
        return IncidentOut.model_validate(_public(doc, counts.get(oid, 0)))

    async def _detail(self, incident_id: ObjectId) -> IncidentDetail:
        doc = await self._incidents.get(incident_id)
        if doc is None:
            raise NotFoundError
        alert_ids = await self._links.alert_ids_for(incident_id, MAX_ALERTS_PER_INCIDENT)
        alerts = await self._alerts.get_many(alert_ids)
        # The count is always the true number of links, never the length of a fetched page.
        count = await self._links.count_for(incident_id)
        link_docs = await self._links.links_for(incident_id, MAX_ALERTS_PER_INCIDENT)
        by_alert = {str(d["alert_id"]): d for d in link_docs}
        # Chronological, as the analyst reads an attack unfold; ties broken by id.
        alerts.sort(key=lambda a: (a.first_seen, a.id))
        return IncidentDetail.model_validate(
            {
                **_public(doc, count),
                "alerts": [a.model_dump() for a in alerts],
                "correlation": [
                    _correlation(a.id, by_alert[a.id]).model_dump()
                    for a in alerts
                    if a.id in by_alert
                ],
            }
        )

    async def _still_open(self, incident_id: ObjectId, undo: Callable[[], Awaitable[None]]) -> None:
        """Atomic closed-incident guard, run after the write it protects.

        The up-front status check gives a clear early error; this one is the real protection:
        if the incident closed between that check and the write, the write is undone and the
        request fails, so a closed incident never keeps a change made after it closed.
        """
        if await self._incidents.touch_unless_closed(incident_id, datetime.now(UTC)):
            return
        await undo()
        raise ConflictError("The incident was closed while this change was being made.")

    async def _check_linkable(self, raw_ids: list[str]) -> list[ObjectId]:
        """Alerts must exist and must not already belong to an incident."""
        ids = [ObjectId(i) for i in raw_ids]
        found = {a.id for a in await self._alerts.get_many(ids)}
        if len(found) != len(ids):
            raise ValidationFailedError("One or more alerts do not exist.")
        taken = await self._links.linked_among(ids)
        if taken:
            refs = sorted({str(d.get("incident_reference")) for d in taken.values()})
            raise ConflictError(
                f"{len(taken)} alert(s) already belong to an incident ({', '.join(refs)}). "
                "An alert can be linked to only one incident."
            )
        return ids

    async def _record_links(
        self,
        reference: str,
        alert_ids: list[ObjectId],
        ctx: ActionContext,
        written: list[ActivityOut],
    ) -> None:
        """History on each alert. Entries are appended to ``written`` as they are stored, so a
        caller rolling back after a failure part-way through can remove every one of them."""
        for alert_id in alert_ids:
            written.append(
                await self._activity.record(
                    TargetType.ALERT,
                    alert_id,
                    ActivityKind.INCIDENT_LINKED,
                    ctx.actor,
                    data={"incident": reference},
                )
            )

    # --- create / read ----------------------------------------------------------------------
    async def create(self, data: IncidentCreate, ctx: ActionContext) -> IncidentDetail:
        alert_oids = await self._check_linkable(data.alert_ids)
        alerts = await self._alerts.get_many(alert_oids)
        severity = data.severity or max(
            (a.severity for a in alerts), key=lambda s: s.rank, default=Severity.MEDIUM
        )
        priority = data.priority or DEFAULT_PRIORITY[severity]
        now = datetime.now(UTC)
        reference = f"INC-{await self._incidents.next_sequence():04d}"
        incident_id = await self._incidents.insert(
            {
                "reference": reference,
                "title": data.title,
                "description": data.description,
                "severity": severity.value,
                "severity_rank": severity.rank,
                "priority": priority.value,
                "status": IncidentStatus.OPEN.value,
                "assignee_id": None,
                "assignee_username": None,
                "created_by": ctx.actor.username,
                "created_by_id": ctx.actor.id,
                "created_at": now,
                "updated_at": now,
                "resolved_at": None,
                "closed_at": None,
                "resolution": None,
                "closure": None,
            }
        )
        written: list[ActivityOut] = []
        try:
            if alert_oids:
                await self._links.link_many(
                    incident_id,
                    reference,
                    alert_oids,
                    linked_by=ctx.actor.id,
                    max_total=MAX_ALERTS_PER_INCIDENT,
                )
            written.append(
                await self._activity.record(
                    TargetType.INCIDENT,
                    incident_id,
                    ActivityKind.CREATED,
                    ctx.actor,
                    data={
                        "alerts": len(alert_oids),
                        "severity": severity.value,
                        "priority": priority.value,
                    },
                )
            )
            await self._record_links(reference, alert_oids, ctx, written)
            detail = await self._detail(incident_id)
        except BaseException:
            # Any failure (a lost race for an alert, a database error, a cancelled request)
            # leaves nothing behind: no incident, no links, no history about either.
            await self._undo_create(incident_id, written)
            raise
        await self._audit_ok(
            ctx,
            AuditAction.INCIDENT_CREATE,
            str(incident_id),
            {"reference": reference, "alerts": len(alert_oids), "severity": severity.value},
        )
        return detail

    async def _undo_create(self, incident_id: ObjectId, written: list[ActivityOut]) -> None:
        await self._cleanup(
            *self._discard_steps(written),
            lambda: self._links.delete_for_incident(incident_id),
            lambda: self._incidents.delete(incident_id),
        )

    async def get(self, incident_id: str) -> IncidentDetail:
        return await self._detail(parse_object_id(incident_id))

    async def search(
        self, flt: IncidentFilter, *, limit: int, cursor: str | None, ascending: bool
    ) -> IncidentPage:
        after = decode_cursor(cursor, ascending=ascending) if cursor else None
        docs = await self._incidents.find_page(
            flt, limit=limit + 1, ascending=ascending, after=after
        )
        page, has_more = docs[:limit], len(docs) > limit
        next_cursor = None
        if has_more and page:
            last = page[-1]
            oid, created = last["_id"], last["created_at"]
            assert isinstance(oid, ObjectId)  # noqa: S101
            assert isinstance(created, datetime)  # noqa: S101
            next_cursor = encode_cursor(created, oid, ascending=ascending)
        ids = [d["_id"] for d in page if isinstance(d["_id"], ObjectId)]
        counts = await self._links.counts(ids) if ids else {}
        items = [
            IncidentOut.model_validate(_public(d, counts.get(d["_id"], 0)))  # type: ignore[call-overload]
            for d in page
        ]
        return IncidentPage(items=items, next_cursor=next_cursor)

    # --- edits ----------------------------------------------------------------------------
    async def update(
        self, incident_id: str, data: IncidentUpdate, ctx: ActionContext
    ) -> IncidentDetail:
        oid, doc, status = await self._load(incident_id)
        if status is IncidentStatus.CLOSED:
            raise ConflictError("A closed incident cannot be edited.")
        changes: Document = {}
        diff: dict[str, Any] = {}
        for field in ("title", "description", "priority", "severity"):
            new = getattr(data, field)
            if new is None:
                continue
            value = new.value if hasattr(new, "value") else new
            if value == doc.get(field):
                continue
            changes[field] = value
            diff[field] = {"from": doc.get(field), "to": value} if field != "description" else True
            if field == "severity":
                changes["severity_rank"] = Severity(value).rank
        if not changes:
            return await self._detail(oid)
        # Compare-and-set on exactly the fields being edited: a concurrent edit of the same
        # field is a conflict, while edits to other fields (or notes, links) are not.
        expected: Document = {field: doc.get(field) for field in diff}
        changes["updated_at"] = datetime.now(UTC)
        if not await self._incidents.update_unless_closed(oid, expected, changes):
            raise ConflictError(
                "The incident was closed, or someone else changed these fields. Reload and retry."
            )
        await self._activity.record(
            TargetType.INCIDENT, oid, ActivityKind.UPDATED, ctx.actor, data={"changes": diff}
        )
        await self._audit_ok(
            ctx, AuditAction.INCIDENT_UPDATE, incident_id, {"fields": sorted(diff)}
        )
        return await self._detail(oid)

    async def assign(
        self, incident_id: str, request: AssignRequest, ctx: ActionContext
    ) -> IncidentDetail:
        oid, doc, status = await self._load(incident_id)
        if status is IncidentStatus.CLOSED:
            raise ConflictError("A closed incident cannot be reassigned.")
        previous = doc.get("assignee_id")
        if request.assignee_id is None:
            if previous is None:
                return await self._detail(oid)
            changes: Document = {"assignee_id": None, "assignee_username": None}
            kind, action = ActivityKind.UNASSIGNED, AuditAction.INCIDENT_UNASSIGN
            data: dict[str, Any] = {"previous": doc.get("assignee_username")}
        else:
            assignee = await self._users.get_assignable(request.assignee_id)
            if previous == assignee.id:
                return await self._detail(oid)
            changes = {"assignee_id": assignee.id, "assignee_username": assignee.username}
            kind, action = ActivityKind.ASSIGNED, AuditAction.INCIDENT_ASSIGN
            data = {"assignee": assignee.username, "previous": doc.get("assignee_username")}
        changes["updated_at"] = datetime.now(UTC)
        expected_assignee = previous if isinstance(previous, str) else None
        if not await self._incidents.update_unless_closed(
            oid, {"assignee_id": expected_assignee}, changes
        ):
            raise ConflictError(
                "The incident was closed or reassigned by someone else. Reload and retry."
            )
        await self._activity.record(TargetType.INCIDENT, oid, kind, ctx.actor, data=data)
        await self._audit_ok(
            ctx, action, incident_id, {"assignee_id": request.assignee_id, "previous_id": previous}
        )
        return await self._detail(oid)

    # --- status ---------------------------------------------------------------------------
    async def change_status(
        self, incident_id: str, change: IncidentStatusChange, ctx: ActionContext
    ) -> IncidentDetail:
        oid, _doc, current = await self._load(incident_id)
        target = change.status
        # Authorization comes before the service's own checks (transition, reopen reason), so a
        # non-admin learns nothing about those and every such attempt is audited. A body that
        # fails schema validation is still rejected earlier, by request parsing (422), without
        # reaching this point or the audit log.
        if current is IncidentStatus.CLOSED and not ctx.actor.role.satisfies(Role.ADMIN):
            await self._audit.record(
                AuditAction.AUTHZ_DENIED,
                AuditOutcome.DENIED,
                actor_id=ctx.actor.id,
                actor_role=ctx.actor.role.value,
                target_type="incident",
                target_id=incident_id,
                ip=ctx.ip,
                request_id=ctx.request_id,
                details={"required": Role.ADMIN.value, "operation": "reopen_closed_incident"},
            )
            raise PermissionDeniedError("Only an admin can reopen a closed incident.")
        check_transition(current, target)
        is_reopen = (current, target) in REOPEN_EDGES
        if is_reopen and not change.note:
            raise ValidationFailedError("A note explaining why is required to reopen an incident.")
        now = datetime.now(UTC)
        changes: Document = {"status": target.value, "updated_at": now}
        if is_reopen:
            changes.update(resolved_at=None, closed_at=None, resolution=None, closure=None)
        if target is IncidentStatus.RESOLVED:
            assert change.resolution is not None  # noqa: S101 - enforced by the schema
            changes["resolved_at"] = now
            changes["resolution"] = {
                **change.resolution.model_dump(mode="json"),
                "resolved_by": ctx.actor.username,
                "resolved_at": now,
            }
        if target is IncidentStatus.CLOSED:
            changes["closed_at"] = now
            changes["closure"] = {
                "note": change.note,
                "closed_by": ctx.actor.username,
                "closed_at": now,
            }
        if not await self._incidents.update_if_status(oid, current, changes):
            raise ConflictError("The incident was changed by someone else. Reload and retry.")
        data: dict[str, Any] = {"from": current.value, "to": target.value}
        if change.resolution:
            data["resolution_type"] = change.resolution.type.value
            data["summary"] = change.resolution.summary
        await self._activity.record(
            TargetType.INCIDENT,
            oid,
            ActivityKind.REOPENED if is_reopen else ActivityKind.STATUS_CHANGED,
            ctx.actor,
            text=change.note,
            data=data,
        )
        action = {
            IncidentStatus.RESOLVED: AuditAction.INCIDENT_RESOLVE,
            IncidentStatus.CLOSED: AuditAction.INCIDENT_CLOSE,
        }.get(target, AuditAction.INCIDENT_STATUS_CHANGE)
        if is_reopen:
            action = AuditAction.INCIDENT_REOPEN
        await self._audit_ok(
            ctx,
            action,
            incident_id,
            {
                "from": current.value,
                "to": target.value,
                "resolution_type": change.resolution.type.value if change.resolution else None,
            },
        )
        return await self._detail(oid)

    # --- alert links ------------------------------------------------------------------------
    async def link_alerts(
        self, incident_id: str, request: LinkAlertsRequest, ctx: ActionContext
    ) -> IncidentDetail:
        oid, doc, status = await self._load(incident_id)
        if status is IncidentStatus.CLOSED:
            raise ConflictError("Alerts cannot be added to a closed incident.")
        alert_oids = await self._check_linkable(request.alert_ids)
        reference = str(doc["reference"])
        batch = await self._links.link_many(
            oid,
            reference,
            alert_oids,
            linked_by=ctx.actor.id,
            max_total=MAX_ALERTS_PER_INCIDENT,
        )
        written: list[ActivityOut] = []
        try:
            await self._still_open(oid, lambda: self._links.unlink_batch(oid, batch))
            written.append(
                await self._activity.record(
                    TargetType.INCIDENT,
                    oid,
                    ActivityKind.ALERT_LINKED,
                    ctx.actor,
                    data={"alert_ids": request.alert_ids},
                )
            )
            await self._record_links(reference, alert_oids, ctx, written)
            detail = await self._detail(oid)
        except BaseException:
            # Any failure after the links were written undoes them and their history, so the
            # request has no effect and a retry does not run into "already linked".
            await self._cleanup(
                *self._discard_steps(written), lambda: self._links.unlink_batch(oid, batch)
            )
            raise
        await self._audit_ok(
            ctx, AuditAction.INCIDENT_ALERT_LINK, incident_id, {"alerts": len(alert_oids)}
        )
        return detail

    async def unlink_alert(
        self, incident_id: str, alert_id: str, ctx: ActionContext
    ) -> IncidentDetail:
        oid, doc, status = await self._load(incident_id)
        if status is IncidentStatus.CLOSED:
            raise ConflictError("Alerts cannot be removed from a closed incident.")
        alert_oid = parse_object_id(alert_id)
        removed = await self._links.unlink(oid, alert_oid)
        if removed is None:
            raise NotFoundError
        written: list[ActivityOut] = []
        try:
            await self._still_open(oid, lambda: self._links.restore(removed))
            written.append(
                await self._activity.record(
                    TargetType.INCIDENT,
                    oid,
                    ActivityKind.ALERT_UNLINKED,
                    ctx.actor,
                    data={"alert_ids": [alert_id]},
                )
            )
            written.append(
                await self._activity.record(
                    TargetType.ALERT,
                    alert_oid,
                    ActivityKind.INCIDENT_UNLINKED,
                    ctx.actor,
                    data={"incident": str(doc["reference"])},
                )
            )
            detail = await self._detail(oid)
        except BaseException:
            # Put the link back and drop its history: the request has no effect.
            # (restore() is idempotent if the closed-incident guard already restored it.)
            await self._cleanup(*self._discard_steps(written), lambda: self._links.restore(removed))
            raise
        if removed.get("method") == "auto" and self._exclusions is not None:
            # Analyst override: the next correlation run must not put this alert back.
            await self._exclusions.add(
                alert_oid, incident_reference=str(doc["reference"]), by=ctx.actor.id
            )
        await self._audit_ok(
            ctx,
            AuditAction.INCIDENT_ALERT_UNLINK,
            incident_id,
            {"alerts": 1, "excluded_from_auto_grouping": removed.get("method") == "auto"},
        )
        return detail

    # --- notes / timeline -------------------------------------------------------------------
    async def add_note(self, incident_id: str, note: NoteIn, ctx: ActionContext) -> ActivityOut:
        oid, _doc, status = await self._load(incident_id)
        if status is IncidentStatus.CLOSED:
            raise ConflictError("A closed incident cannot take new notes.")
        entry = await self._activity.record(
            TargetType.INCIDENT, oid, ActivityKind.NOTE, ctx.actor, text=note.text
        )
        try:
            await self._still_open(oid, lambda: self._activity.discard(entry.id))
        except BaseException:
            await self._cleanup(lambda: self._activity.discard(entry.id))  # idempotent
            raise
        await self._audit_ok(
            ctx, AuditAction.INCIDENT_NOTE_ADD, incident_id, {"length": len(note.text)}
        )
        return entry

    @staticmethod
    async def _cleanup(*steps: Callable[[], Awaitable[None]]) -> None:
        """Run compensation steps to completion, whatever happened to the request.

        Shielded, so a cancelled request still finishes its cleanup; each step is independent,
        so one failing (for example during a database outage) neither skips the others nor
        replaces the error being propagated. Failures are logged loudly.
        """
        with anyio.CancelScope(shield=True):
            for step in steps:
                try:
                    await step()
                except Exception:
                    _logger.error("incident.cleanup_failed", exc_info=True)

    def _discard_steps(self, written: list[ActivityOut]) -> list[Callable[[], Awaitable[None]]]:
        return [partial(self._activity.discard, entry.id) for entry in written]

    async def timeline(self, incident_id: str, *, limit: int, cursor: str | None) -> ActivityPage:
        if not 1 <= limit <= MAX_LIMIT:
            raise ValidationFailedError("Invalid limit.")
        oid, _doc, _status = await self._load(incident_id)
        return await self._activity.list(TargetType.INCIDENT, oid, limit=limit, cursor=cursor)
