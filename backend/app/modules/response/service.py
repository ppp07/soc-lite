"""Simulated response playbooks: definitions, the approval lifecycle and the run loop (ADR-0019).

Everything here stays inside SOC-Lite. The only thing a step can do is call ``simulate`` from the
closed registry, which returns a stamped, structured description of what *would* happen. This
module has no way to start a process, open a socket or touch the host (a static test enforces it).
"""

import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from bson import ObjectId
from pydantic import ValidationError
from pymongo.errors import DuplicateKeyError

from app.common.context import ActionContext
from app.common.ids import parse_object_id
from app.common.pagination import decode_cursor, encode_cursor
from app.core.config import Settings
from app.core.errors import (
    ConflictError,
    NotFoundError,
    PermissionDeniedError,
    ValidationFailedError,
)
from app.modules.activity.schemas import ActivityKind, TargetType
from app.modules.activity.service import ActivityService
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.detection.service import AlertsService
from app.modules.incidents.links import IncidentLinks
from app.modules.incidents.repository import IncidentsRepository
from app.modules.response.actions import (
    ACTIONS,
    ActionFailed,
    ActionType,
    SimContext,
    describe_actions,
    simulate,
)
from app.modules.response.engine import (
    decide_step,
    definition_hash,
    definition_snapshot,
    final_status,
)
from app.modules.response.repository import Doc, ExecutionsRepository, PlaybooksRepository
from app.modules.response.schemas import (
    RUNNABLE_INCIDENT_STATUSES,
    ActionTypeList,
    ActionTypeOut,
    ApprovalOut,
    DecisionRequest,
    ExecutionDetail,
    ExecutionOut,
    ExecutionPage,
    ExecutionStatus,
    LaunchRequest,
    PlaybookBody,
    PlaybookCreate,
    PlaybookOut,
    PlaybookPage,
    PlaybookUpdate,
    RejectRequest,
    StepOut,
    StepStatus,
    StepSummary,
)
from app.modules.response.transitions import check_transition
from app.modules.users.schemas import Role, UserRecord

_logger = structlog.get_logger(__name__)
SIMULATION_NOTICE = (
    "Every action is a simulation inside SOC-Lite. Nothing changes a real firewall, account or "
    "endpoint, and no real message is sent."
)
MAX_EVIDENCE_ALERTS = 100


def _now() -> datetime:
    return datetime.now(UTC)


def _user_ref(user: UserRecord) -> dict[str, str]:
    return {"id": user.id, "username": user.username}


def _playbook_out(doc: Doc) -> PlaybookOut:
    return PlaybookOut.model_validate(
        {
            **{k: doc.get(k) for k in (*PlaybookBody.model_fields, "version", "definition_hash")},
            "id": str(doc["_id"]),
            "created_by": doc.get("created_by"),
            "created_at": doc.get("created_at"),
            "updated_by": doc.get("updated_by"),
            "updated_at": doc.get("updated_at"),
        }
    )


def _steps_out(doc: Doc) -> list[StepOut]:
    return [StepOut.model_validate(s) for s in doc.get("steps", [])]


def _summary(steps: list[StepOut]) -> StepSummary:
    def count(status: StepStatus) -> int:
        return sum(1 for s in steps if s.status is status)

    return StepSummary(
        total=len(steps),
        completed=count(StepStatus.COMPLETED),
        failed=count(StepStatus.FAILED),
        skipped=count(StepStatus.SKIPPED),
        cancelled=count(StepStatus.CANCELLED),
    )


def _execution_fields(doc: Doc) -> dict[str, Any]:
    steps = _steps_out(doc)
    approval = doc.get("approval") or {}
    return {
        "id": str(doc["_id"]),
        "reference": doc.get("reference"),
        "incident": {"id": str(doc["incident_id"]), "reference": doc.get("incident_reference")},
        "playbook": {
            "id": str(doc["playbook_id"]),
            "name": doc.get("playbook_name"),
            "version": doc.get("playbook_version"),
            "definition_hash": doc.get("definition_hash"),
        },
        "status": doc.get("status"),
        "requested_by": doc.get("requested_by"),
        "requested_at": doc.get("requested_at"),
        "note": doc.get("note"),
        "approval": ApprovalOut.model_validate(
            {
                "required": approval.get("required", True),
                "decision": approval.get("decision"),
                "decided_by": approval.get("decided_by"),
                "decided_at": approval.get("decided_at"),
                "note": approval.get("note"),
            }
        ),
        "started_at": doc.get("started_at"),
        "finished_at": doc.get("finished_at"),
        "cancel_requested": bool(doc.get("cancel_requested", False)),
        "cancelled_by": doc.get("cancelled_by"),
        "steps": steps,
        "summary": _summary(steps),
    }


def _execution_out(doc: Doc) -> ExecutionOut:
    return ExecutionOut.model_validate(_execution_fields(doc))


def _execution_detail(doc: Doc) -> ExecutionDetail:
    return ExecutionDetail.model_validate(
        {**_execution_fields(doc), "playbook_snapshot": doc.get("snapshot") or {}}
    )


def applies(playbook: Doc, incident: Doc) -> bool:
    return (
        bool(playbook.get("enabled"))
        and incident.get("severity") in playbook.get("severities", [])
        and incident.get("status") in playbook.get("incident_statuses", [])
    )


class ResponseService:
    def __init__(
        self,
        settings: Settings,
        playbooks: PlaybooksRepository,
        executions: ExecutionsRepository,
        incidents: IncidentsRepository,
        links: IncidentLinks,
        alerts: AlertsService,
        activity: ActivityService,
        audit: AuditService,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self._settings = settings
        self._playbooks = playbooks
        self._executions = executions
        self._incidents = incidents
        self._links = links
        self._alerts = alerts
        self._activity = activity
        self._audit = audit
        self._clock = clock

    # --- catalog and playbook definitions ---------------------------------------------------
    def action_types(self) -> ActionTypeList:
        return ActionTypeList(
            items=[ActionTypeOut.model_validate(a) for a in describe_actions()],
            notice=SIMULATION_NOTICE,
        )

    async def list_playbooks(
        self, *, enabled: bool | None, applicable_to: str | None
    ) -> PlaybookPage:
        docs = await self._playbooks.list(enabled=enabled)
        if applicable_to is not None:
            incident = await self._incidents.get(parse_object_id(applicable_to))
            if incident is None:
                raise NotFoundError
            docs = [d for d in docs if applies(d, incident)]
        return PlaybookPage(items=[_playbook_out(d) for d in docs])

    async def get_playbook(self, playbook_id: str) -> PlaybookOut:
        doc = await self._playbooks.get(parse_object_id(playbook_id))
        if doc is None:
            raise NotFoundError
        return _playbook_out(doc)

    async def create_playbook(self, body: PlaybookCreate, ctx: ActionContext) -> PlaybookOut:
        now = self._clock()
        data = body.model_dump(mode="json")
        document: Doc = {
            **data,
            "name_key": body.name.casefold(),
            "version": 1,
            "definition_hash": definition_hash(definition_snapshot(data)),
            "created_by": ctx.actor.id,
            "created_at": now,
            "updated_by": ctx.actor.id,
            "updated_at": now,
        }
        try:
            oid = await self._playbooks.insert(document)
        except DuplicateKeyError:
            raise ConflictError("A playbook with this name already exists.") from None
        await self._audit_ok(
            ctx, AuditAction.PLAYBOOK_CREATE, "playbook", str(oid),
            {"name": body.name, "steps": len(body.steps), "enabled": body.enabled},
        )  # fmt: skip
        return _playbook_out({**document, "_id": oid})

    async def update_playbook(
        self, playbook_id: str, body: PlaybookUpdate, ctx: ActionContext
    ) -> PlaybookOut:
        oid = parse_object_id(playbook_id)
        current = await self._playbooks.get(oid)
        if current is None:
            raise NotFoundError
        changed = body.model_fields_set - {"expected_version"}
        if any(getattr(body, f) is None for f in changed):
            raise ValidationFailedError("Fields that are sent must not be null.")
        merged = {f: current.get(f) for f in PlaybookBody.model_fields}
        merged.update({f: getattr(body, f) for f in changed})
        try:
            validated = PlaybookBody.model_validate(
                {
                    **merged,
                    "steps": [
                        s.model_dump() if hasattr(s, "model_dump") else s
                        for s in merged["steps"] or []
                    ],
                }
            )
        except ValidationError as exc:
            problems = "; ".join(
                f"{'.'.join(str(p) for p in e['loc']) or 'playbook'}: {e['msg']}"
                for e in exc.errors()[:3]
            )
            raise ValidationFailedError(problems[:400]) from None
        data = validated.model_dump(mode="json")
        changes: Doc = {
            **data,
            "name_key": validated.name.casefold(),
            "definition_hash": definition_hash(definition_snapshot(data)),
            "updated_by": ctx.actor.id,
            "updated_at": self._clock(),
        }
        try:
            updated = await self._playbooks.update_if_version(oid, body.expected_version, changes)
        except DuplicateKeyError:
            raise ConflictError("A playbook with this name already exists.") from None
        if updated is None:
            raise ConflictError(
                "This playbook was changed by someone else. Reload it and apply your edit again."
            )
        await self._audit_ok(
            ctx, AuditAction.PLAYBOOK_UPDATE, "playbook", playbook_id,
            {"fields": sorted(changed), "version": updated.get("version")},
        )  # fmt: skip
        return _playbook_out(updated)

    # --- reading executions -----------------------------------------------------------------
    async def get_execution(self, execution_id: str) -> ExecutionDetail:
        doc = await self._executions.get(parse_object_id(execution_id))
        if doc is None:
            raise NotFoundError
        return _execution_detail(doc)

    async def list_executions(
        self,
        *,
        incident_id: str | None,
        playbook_id: str | None,
        statuses: tuple[ExecutionStatus, ...],
        limit: int,
        cursor: str | None,
    ) -> ExecutionPage:
        after = decode_cursor(cursor, ascending=False) if cursor else None
        docs = await self._executions.find_page(
            incident_id=parse_object_id(incident_id) if incident_id else None,
            playbook_id=parse_object_id(playbook_id) if playbook_id else None,
            statuses=tuple(s.value for s in statuses),
            limit=limit + 1,
            after=after,
        )
        page, more = docs[:limit], len(docs) > limit
        next_cursor = None
        if more and page:
            last = page[-1]
            next_cursor = encode_cursor(last["requested_at"], last["_id"], ascending=False)
        return ExecutionPage(items=[_execution_out(d) for d in page], next_cursor=next_cursor)

    # --- lifecycle --------------------------------------------------------------------------
    async def launch(
        self, incident_id: str, body: LaunchRequest, ctx: ActionContext
    ) -> ExecutionDetail:
        incident_oid = parse_object_id(incident_id)
        incident = await self._incidents.get(incident_oid)
        if incident is None:
            raise NotFoundError
        playbook = await self._playbooks.get(parse_object_id(body.playbook_id))
        if playbook is None:
            raise NotFoundError
        if not playbook.get("enabled"):
            raise ConflictError("This playbook is disabled.")
        if incident.get("status") not in {s.value for s in RUNNABLE_INCIDENT_STATUSES}:
            raise ConflictError(
                "Playbooks can only run on open, investigating or contained incidents."
            )
        if not applies(playbook, incident):
            raise ConflictError(
                "This playbook does not apply to this incident's severity or status."
            )
        if await self._executions.count_active() >= self._settings.response_max_active_executions:
            raise ConflictError("Too many executions are active. Finish or cancel some first.")

        snapshot = definition_snapshot(playbook)
        # Never trust the stored hash blindly: an execution freezes what the definition is *now*.
        frozen_hash = definition_hash(snapshot)
        needs_approval = bool(snapshot["requires_approval"])
        now = self._clock()
        reference = f"RSP-{await self._executions.next_sequence():06d}"
        steps = [
            {
                "id": s["id"],
                "action": s["action"],
                "label": ACTIONS[ActionType(s["action"])].label,
                "status": StepStatus.PENDING.value,
                "depends_on": s["depends_on"],
                "condition": s.get("condition"),
            }
            for s in snapshot["steps"]
        ]
        document: Doc = {
            "reference": reference,
            "incident_id": incident_oid,
            "incident_reference": incident.get("reference"),
            "playbook_id": playbook["_id"],
            "playbook_name": playbook.get("name"),
            "playbook_version": playbook.get("version"),
            "definition_hash": frozen_hash,
            "snapshot": snapshot,
            "status": (
                ExecutionStatus.PENDING_APPROVAL if needs_approval else ExecutionStatus.APPROVED
            ).value,
            "active": True,
            "requested_by": _user_ref(ctx.actor),
            "requested_at": now,
            "note": body.note,
            "approval": {
                "required": needs_approval,
                "decision": None if needs_approval else "approved",
                "decided_by": None,
                "decided_at": None if needs_approval else now,
                "note": None if needs_approval else "Not required by this playbook.",
            },
            "steps": steps,
            "cancel_requested": False,
        }  # fmt: skip
        try:
            oid = await self._executions.insert(document)
        except DuplicateKeyError:
            existing = await self._executions.active_for(incident_oid, playbook["_id"])
            ref = existing.get("reference") if existing else "an earlier request"
            raise ConflictError(
                f"This playbook already has an active execution for this incident ({ref})."
            ) from None
        stored = {**document, "_id": oid}
        await self._activity.record(
            TargetType.INCIDENT, incident_oid, ActivityKind.RESPONSE_REQUESTED, ctx.actor,
            text=f"Requested simulated playbook '{playbook.get('name')}' ({reference}).",
            data={"execution_id": str(oid), "reference": reference, "simulated": True},
        )  # fmt: skip
        await self._audit_ok(
            ctx, AuditAction.RESPONSE_REQUEST, "execution", str(oid),
            {"reference": reference, "incident": incident.get("reference"),
             "playbook": playbook.get("name"), "needs_approval": needs_approval},
        )  # fmt: skip
        return _execution_detail(stored)

    async def _load(self, execution_id: str) -> tuple[ObjectId, Doc, ExecutionStatus]:
        oid = parse_object_id(execution_id)
        doc = await self._executions.get(oid)
        if doc is None:
            raise NotFoundError
        try:
            return oid, doc, ExecutionStatus(str(doc.get("status")))
        except ValueError:
            raise ConflictError("This execution has an unrecognised status.") from None

    async def _require_runnable_incident(self, doc: Doc) -> Doc:
        incident = await self._incidents.get(doc["incident_id"])
        if incident is None:
            raise ConflictError("The incident no longer exists.")
        if incident.get("status") not in {s.value for s in RUNNABLE_INCIDENT_STATUSES}:
            raise ConflictError("The incident is no longer open, so this response cannot proceed.")
        return incident

    async def _denied(self, ctx: ActionContext, execution_id: str, operation: str) -> None:
        await self._audit.record(
            AuditAction.AUTHZ_DENIED, AuditOutcome.DENIED,
            actor_id=ctx.actor.id, actor_role=ctx.actor.role.value,
            target_type="execution", target_id=execution_id, ip=ctx.ip, request_id=ctx.request_id,
            details={"operation": operation},
        )  # fmt: skip

    async def approve(
        self, execution_id: str, body: DecisionRequest, ctx: ActionContext
    ) -> ExecutionDetail:
        oid, doc, current = await self._load(execution_id)
        self_approval = doc["requested_by"]["id"] == ctx.actor.id
        if self_approval and not self._settings.response_allow_self_approval:
            await self._denied(ctx, execution_id, "approve_own_request")
            raise PermissionDeniedError("You cannot approve a request you made yourself.")
        check_transition(current, ExecutionStatus.APPROVED)
        await self._require_runnable_incident(doc)
        updated = await self._executions.transition(
            oid, current,
            {"status": ExecutionStatus.APPROVED.value,
             "approval.decision": "approved", "approval.decided_by": _user_ref(ctx.actor),
             "approval.decided_at": self._clock(), "approval.note": body.note},
        )  # fmt: skip
        if updated is None:
            raise ConflictError("This execution was changed by someone else. Reload it.")
        await self._activity.record(
            TargetType.INCIDENT, doc["incident_id"], ActivityKind.RESPONSE_APPROVED, ctx.actor,
            text=f"Approved simulated playbook run {doc['reference']}.",
            data={"execution_id": execution_id, "reference": doc["reference"], "simulated": True},
        )  # fmt: skip
        await self._audit_ok(
            ctx, AuditAction.RESPONSE_APPROVE, "execution", execution_id,
            {"reference": doc["reference"], "self_approval": self_approval},
        )  # fmt: skip
        return _execution_detail(updated)

    async def reject(
        self, execution_id: str, body: RejectRequest, ctx: ActionContext
    ) -> ExecutionDetail:
        oid, doc, current = await self._load(execution_id)
        check_transition(current, ExecutionStatus.REJECTED)
        now = self._clock()
        updated = await self._executions.transition(
            oid, current,
            {"status": ExecutionStatus.REJECTED.value, "finished_at": now,
             "approval.decision": "rejected", "approval.decided_by": _user_ref(ctx.actor),
             "approval.decided_at": now, "approval.note": body.note,
             "steps": _cancel_pending(doc, "rejected")},
            finish=True,
        )  # fmt: skip
        if updated is None:
            raise ConflictError("This execution was changed by someone else. Reload it.")
        await self._activity.record(
            TargetType.INCIDENT, doc["incident_id"], ActivityKind.RESPONSE_REJECTED, ctx.actor,
            text=f"Rejected simulated playbook run {doc['reference']}: {body.note}",
            data={"execution_id": execution_id, "reference": doc["reference"], "simulated": True},
        )  # fmt: skip
        await self._audit_ok(
            ctx, AuditAction.RESPONSE_REJECT, "execution", execution_id,
            {"reference": doc["reference"]},
        )  # fmt: skip
        return _execution_detail(updated)

    async def cancel(
        self, execution_id: str, body: DecisionRequest, ctx: ActionContext
    ) -> ExecutionDetail:
        oid, doc, current = await self._load(execution_id)
        is_owner = doc["requested_by"]["id"] == ctx.actor.id
        if not (is_owner or ctx.actor.role.satisfies(Role.ADMIN)):
            await self._denied(ctx, execution_id, "cancel_others_execution")
            raise PermissionDeniedError("Only the requester or an admin can cancel this execution.")
        check_transition(current, ExecutionStatus.CANCELLED)
        by = _user_ref(ctx.actor)
        if current is ExecutionStatus.RUNNING:
            updated = await self._executions.request_cancel(oid, by, self._clock())
            if updated is None:  # it finished between the read and now
                raise ConflictError("This execution is no longer running.")
        else:
            updated = await self._executions.transition(
                oid, current,
                {"status": ExecutionStatus.CANCELLED.value, "finished_at": self._clock(),
                 "cancelled_by": by, "steps": _cancel_pending(doc, "cancelled")},
                finish=True,
            )  # fmt: skip
            if updated is None:
                raise ConflictError("This execution was changed by someone else. Reload it.")
        await self._activity.record(
            TargetType.INCIDENT, doc["incident_id"], ActivityKind.RESPONSE_CANCELLED, ctx.actor,
            text=f"Cancelled simulated playbook run {doc['reference']}"
            + (" (stops before its next step)." if current is ExecutionStatus.RUNNING else "."),
            data={"execution_id": execution_id, "reference": doc["reference"], "simulated": True},
        )  # fmt: skip
        await self._audit_ok(
            ctx, AuditAction.RESPONSE_CANCEL, "execution", execution_id,
            {"reference": doc["reference"], "was": current.value, "note": body.note or ""},
        )  # fmt: skip
        return _execution_detail(updated)

    # --- running ----------------------------------------------------------------------------
    async def _sim_context(self, doc: Doc, incident: Doc) -> SimContext:
        alert_ids = await self._links.alert_ids_for(incident["_id"], MAX_EVIDENCE_ALERTS)
        alerts = await self._alerts.get_many(alert_ids)
        raw = incident.get("entities")
        entities: dict[str, Any] = raw if isinstance(raw, dict) else {}
        # Manual incidents store no entities of their own: the linked alerts are the source.
        ips = {*map(str, entities.get("ips", [])), *(i for a in alerts for i in a.entities.ips)}
        users = {
            *map(str, entities.get("users", [])),
            *(u for a in alerts for u in a.entities.users),
        }
        return SimContext(
            execution_reference=str(doc["reference"]),
            incident_reference=str(incident.get("reference")),
            incident_title=str(incident.get("title")),
            severity=str(incident.get("severity")),
            status=str(incident.get("status")),
            assignee=incident.get("assignee_username") or None,
            ips=tuple(sorted(ips)),
            users=tuple(sorted(users)),
            alerts=tuple(
                {
                    "id": a.id, "title": a.title, "rule_key": a.rule_key,
                    "severity": a.severity.value, "status": a.status.value,
                    "first_seen": a.first_seen.isoformat(), "last_seen": a.last_seen.isoformat(),
                }
                for a in alerts
            ),
            evidence_event_count=sum(len(a.evidence_event_ids) for a in alerts),
            now=self._clock(),
        )  # fmt: skip

    async def run(self, execution_id: str, ctx: ActionContext) -> ExecutionDetail:
        oid, doc, current = await self._load(execution_id)
        check_transition(current, ExecutionStatus.RUNNING)
        incident = await self._require_runnable_incident(doc)
        token = secrets.token_hex(16)
        now = self._clock()
        claimed = await self._executions.transition(
            oid, current,
            {"status": ExecutionStatus.RUNNING.value, "run_token": token, "started_at": now,
             "heartbeat_at": now, "run_by": _user_ref(ctx.actor)},
        )  # fmt: skip
        if claimed is None:
            raise ConflictError("This execution was started or changed by someone else.")
        await self._audit_ok(
            ctx,
            AuditAction.RESPONSE_RUN,
            "execution",
            execution_id,
            {"reference": doc["reference"]},
        )
        final = await self._run_steps(oid, claimed, incident, token)
        await self._activity.record(
            TargetType.INCIDENT, doc["incident_id"], ActivityKind.RESPONSE_FINISHED, ctx.actor,
            text=f"Simulated playbook run {doc['reference']} finished: {final['status']}.",
            data={"execution_id": execution_id, "reference": doc["reference"],
                  "status": final["status"], "simulated": True},
        )  # fmt: skip
        await self._audit.record(
            AuditAction.RESPONSE_FINISH,
            AuditOutcome.FAILURE if final["status"] == "failed" else AuditOutcome.SUCCESS,
            actor_id=ctx.actor.id, actor_role=ctx.actor.role.value,
            target_type="execution", target_id=execution_id, ip=ctx.ip, request_id=ctx.request_id,
            details={"reference": doc["reference"], "status": final["status"],
                     "summary": _summary(_steps_out(final)).model_dump()},
        )  # fmt: skip
        return _execution_detail(final)

    async def _run_steps(self, oid: ObjectId, doc: Doc, incident: Doc, token: str) -> Doc:
        sim = await self._sim_context(doc, incident)
        snapshot_steps: list[dict[str, Any]] = doc["snapshot"]["steps"]
        statuses: dict[str, StepStatus] = {}
        aborted: str | None = None  # why the run stopped early, if it did
        for index, step in enumerate(snapshot_steps):
            stored = dict(doc["steps"][index])
            if aborted is None:
                aborted = await self._should_stop(oid, doc["incident_id"])
            if aborted is not None:
                stored.update(status=StepStatus.CANCELLED.value, skipped_reason=aborted)
                statuses[step["id"]] = StepStatus.CANCELLED
                if not await self._executions.set_step(oid, token, index, stored, self._clock()):
                    return await self._lost(oid)
                continue
            run, reason = decide_step(step, statuses, sim)
            if not run:
                stored.update(status=StepStatus.SKIPPED.value, skipped_reason=reason)
                statuses[step["id"]] = StepStatus.SKIPPED
                if not await self._executions.set_step(oid, token, index, stored, self._clock()):
                    return await self._lost(oid)
                continue
            stored.update(status=StepStatus.RUNNING.value, started_at=self._clock())
            if not await self._executions.set_step(oid, token, index, stored, self._clock()):
                return await self._lost(oid)
            outcome, result, error = self._simulate_step(step, sim)
            stored.update(
                status=outcome.value, finished_at=self._clock(), result=result, error=error
            )
            statuses[step["id"]] = outcome
            if not await self._executions.set_step(oid, token, index, stored, self._clock()):
                return await self._lost(oid)
        latest = await self._executions.get(oid) or doc
        cancelled = aborted is not None
        status = final_status(statuses.values(), cancelled=cancelled)
        extra: Doc = {}
        if aborted == "incident_state_changed" and not latest.get("cancelled_by"):
            extra["cancelled_by"] = {"id": "system", "username": "system"}
        finished = await self._executions.transition(
            oid, ExecutionStatus.RUNNING,
            {"status": status.value, "finished_at": self._clock(), **extra},
            extra_filter={"run_token": token}, finish=True,
        )  # fmt: skip
        if finished is None:
            return await self._lost(oid)
        return finished

    async def _lost(self, oid: ObjectId) -> Doc:
        """The run no longer owns this execution (it was recovered as stale): report as stored."""
        current = await self._executions.get(oid)
        if current is None:
            raise NotFoundError
        return current

    async def _should_stop(self, oid: ObjectId, incident_id: ObjectId) -> str | None:
        current = await self._executions.get(oid)
        if current is not None and current.get("cancel_requested"):
            return "cancelled"
        incident = await self._incidents.get(incident_id)
        if incident is None or incident.get("status") not in {
            s.value for s in RUNNABLE_INCIDENT_STATUSES
        }:
            return "incident_state_changed"
        return None

    @staticmethod
    def _simulate_step(
        step: dict[str, Any], sim: SimContext
    ) -> tuple[StepStatus, dict[str, Any] | None, str | None]:
        try:
            result = simulate(ActionType(step["action"]), step["params"], sim)
        except ActionFailed as exc:
            return StepStatus.FAILED, None, str(exc)[:300]
        except Exception:
            _logger.error("response.step_unexpected_error", step=step["id"], exc_info=True)
            return StepStatus.FAILED, None, "Unexpected error while simulating this step."
        return StepStatus.COMPLETED, result, None

    # --- recovery ---------------------------------------------------------------------------
    async def recover_stale(self) -> int:
        """Close out runs whose process died mid-way. Finished steps keep their results; the
        interrupted and unstarted ones are marked, so no history is lost."""
        cutoff = self._clock() - timedelta(seconds=self._settings.response_stale_after_seconds)
        recovered = 0
        for doc in await self._executions.stale_running(cutoff):
            steps = []
            for step in doc["steps"]:
                if step["status"] in (StepStatus.RUNNING.value, StepStatus.PENDING.value):
                    interrupted = step["status"] == StepStatus.RUNNING.value
                    step = {
                        **step,
                        "status": (
                            StepStatus.FAILED if interrupted else StepStatus.CANCELLED
                        ).value,
                        "finished_at": self._clock(),
                        "error": "Interrupted: SOC-Lite stopped while this step ran."
                        if interrupted
                        else None,
                        "skipped_reason": None if interrupted else "run_interrupted",
                    }
                steps.append(step)
            status = final_status((StepStatus(s["status"]) for s in steps), cancelled=False)
            if all(s["status"] == StepStatus.CANCELLED.value for s in steps):
                status = ExecutionStatus.FAILED
            updated = await self._executions.transition(
                doc["_id"], ExecutionStatus.RUNNING,
                {"status": status.value, "finished_at": self._clock(), "steps": steps,
                 "recovered": True},
                extra_filter={"run_token": doc.get("run_token")}, finish=True,
            )  # fmt: skip
            if updated is None:
                continue
            recovered += 1
            await self._audit.record(
                AuditAction.RESPONSE_RECOVER, AuditOutcome.SUCCESS,
                target_type="execution", target_id=str(doc["_id"]),
                details={"reference": doc["reference"], "status": status.value},
            )  # fmt: skip
            await self._activity.record_system(
                TargetType.INCIDENT, doc["incident_id"], ActivityKind.RESPONSE_FINISHED,
                text=f"Simulated playbook run {doc['reference']} was interrupted: {status.value}.",
                data={"execution_id": str(doc["_id"]), "reference": doc["reference"],
                      "status": status.value, "simulated": True},
            )  # fmt: skip
        return recovered

    # --- shared -----------------------------------------------------------------------------
    async def _audit_ok(
        self, ctx: ActionContext, action: AuditAction, target_type: str, target_id: str,
        details: dict[str, Any],
    ) -> None:  # fmt: skip
        await self._audit.record(
            action, AuditOutcome.SUCCESS,
            actor_id=ctx.actor.id, actor_role=ctx.actor.role.value,
            target_type=target_type, target_id=target_id, ip=ctx.ip, request_id=ctx.request_id,
            details=details,
        )  # fmt: skip


def _cancel_pending(doc: Doc, reason: str) -> list[Doc]:
    return [
        {**s, "status": StepStatus.CANCELLED.value, "skipped_reason": reason}
        if s["status"] == StepStatus.PENDING.value
        else s
        for s in doc["steps"]
    ]
