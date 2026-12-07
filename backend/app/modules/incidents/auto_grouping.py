"""Applies a correlation plan to the database (ADR-0018).

Safety properties, each covered by an integration test:

* **Idempotent.** An alert has at most one incident (unique index on ``incident_alerts``), and
  already linked or excluded alerts are never candidates, so re-running changes nothing.
* **Concurrent-safe without transactions.** Alerts are *claimed first* (links inserted under a
  fresh incident id) and the incident document is created second. Two runs racing for the same
  alerts: the loser's link insert hits the unique index, nothing of it is left behind and it
  counts a ``conflict``; the next run attaches whatever is still unlinked. A duplicate incident
  is never visible.
* **Closed incidents are untouched** (a guard runs after the write; if the incident closed in
  between, the write is undone). A reopen is a compare-and-set on the status it read.
* **No outbound or response action.** The only effects are rows in SOC-Lite's own collections.
"""

import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from bson import ObjectId
from pymongo.asynchronous.database import AsyncDatabase

from app.core.config import Settings
from app.core.errors import ConflictError
from app.db.client import Document
from app.modules.activity.schemas import ActivityKind, TargetType
from app.modules.activity.service import ActivityService
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.detection.repository import AlertsRepository
from app.modules.events.schemas import Severity
from app.modules.incidents.correlation import (
    AlertFacts,
    Attachment,
    CorrelationConfig,
    IncidentFacts,
    NewGroup,
    Reason,
    is_core,
    plan_correlation,
)
from app.modules.incidents.exclusions import CorrelationExclusions
from app.modules.incidents.links import IncidentLinks
from app.modules.incidents.repository import IncidentsRepository
from app.modules.incidents.schemas import (
    MAX_ALERTS_PER_INCIDENT,
    CorrelationSummary,
    IncidentStatus,
)
from app.modules.incidents.service import DEFAULT_PRIORITY

_logger = structlog.get_logger(__name__)

SYSTEM = "system"
MAX_ENTITIES = 50  # per kind, stored on the incident
MAX_CANDIDATE_INCIDENTS = 2_000


def config_from(settings: Settings) -> CorrelationConfig:
    return CorrelationConfig(
        window=timedelta(seconds=settings.incident_correlation_window_seconds),
        min_severity=Severity(settings.incident_min_severity),
        solo_min_severity=Severity(settings.incident_solo_min_severity),
        min_alerts=settings.incident_min_alerts,
        reopen_window=timedelta(seconds=settings.incident_reopen_window_seconds),
    )


def _aware(value: object) -> datetime | None:
    if not isinstance(value, datetime):
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _strings(value: object) -> frozenset[str]:
    if not isinstance(value, list):
        return frozenset()
    return frozenset(v for v in value if isinstance(v, str))


def alert_facts(doc: Document) -> AlertFacts | None:
    """None for a malformed alert document (never raises: stored data is a trust boundary)."""
    try:
        first, last = _aware(doc.get("first_seen")), _aware(doc.get("last_seen"))
        entities = doc.get("entities")
        ent = entities if isinstance(entities, dict) else {}
        if first is None or last is None or not isinstance(doc.get("rule_key"), str):
            return None
        return AlertFacts(
            id=str(doc["_id"]),
            rule_key=str(doc["rule_key"]),
            rule_name=str(doc.get("rule_name") or doc["rule_key"]),
            severity=Severity(str(doc.get("severity"))),
            first_seen=first,
            last_seen=max(first, last),
            ips=_strings(ent.get("ips")),
            users=frozenset(u.lower() for u in _strings(ent.get("users"))),
        )
    except (ValueError, KeyError):
        return None


def incident_facts(doc: Document) -> IncidentFacts | None:
    try:
        first, last = _aware(doc.get("first_alert_at")), _aware(doc.get("last_alert_at"))
        entities = doc.get("entities")
        ent = entities if isinstance(entities, dict) else {}
        if first is None or last is None:
            return None
        return IncidentFacts(
            id=str(doc["_id"]),
            reference=str(doc["reference"]),
            status=IncidentStatus(str(doc.get("status"))),
            auto=doc.get("origin") == "auto",
            ips=_strings(ent.get("ips")),
            users=frozenset(u.lower() for u in _strings(ent.get("users"))),
            first_alert_at=first,
            last_alert_at=last,
            resolved_at=_aware(doc.get("resolved_at")),
        )
    except (ValueError, KeyError):
        return None


def reason_doc(reason: Reason) -> Document:
    return {
        "role": reason.role,
        "matched": reason.matched,
        "signals": [{"type": t, "value": v} for t, v in reason.signals],
        "gap_seconds": reason.gap_seconds,
    }


def _signal_text(reason: Reason) -> str:
    return ", ".join(f"{t.replace('_', ' ')} {v}" for t, v in reason.signals[:3]) or "seed alert"


def _headline(alerts: list[AlertFacts]) -> str:
    ips: dict[str, int] = {}
    for a in alerts:
        for ip in a.ips:
            ips[ip] = ips.get(ip, 0) + 1
    if ips:
        top = sorted(ips.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        return f"Activity from {top}"
    users = sorted({u for a in alerts for u in a.users})
    return f"Activity on account {users[0]}" if users else "Related alerts"


class IncidentCorrelationService:
    def __init__(
        self,
        settings: Settings,
        alerts: AlertsRepository,
        incidents: IncidentsRepository,
        links: IncidentLinks,
        exclusions: CorrelationExclusions,
        activity: ActivityService,
        audit: AuditService,
    ) -> None:
        self._settings = settings
        self._alerts = alerts
        self._incidents = incidents
        self._links = links
        self._exclusions = exclusions
        self._activity = activity
        self._audit = audit

    async def run(self, now: datetime | None = None) -> CorrelationSummary:
        now = now or datetime.now(UTC)
        s = self._settings
        config = config_from(s)
        lookback = timedelta(seconds=s.incident_correlation_lookback_seconds)
        docs, truncated = await self._alerts.find_recent_open(
            now - lookback, s.incident_max_alerts_per_run
        )
        ids = [d["_id"] for d in docs if isinstance(d["_id"], ObjectId)]
        taken = set(await self._links.linked_among(ids)) if ids else set()
        taken |= await self._exclusions.among(ids) if ids else set()
        facts = [x for d in docs if d["_id"] not in taken and (x := alert_facts(d)) is not None]
        summary: dict[str, int] = dict.fromkeys(
            ("created", "attached", "reopened", "conflicts", "errors"), 0
        )
        plan_incidents = [
            i
            for d in await self._incidents.correlation_candidates(
                now - lookback - config.window, MAX_CANDIDATE_INCIDENTS
            )
            if (i := incident_facts(d)) is not None
        ]
        plan = plan_correlation(facts, plan_incidents, now, config)
        for att in plan.attachments:
            try:
                await self._attach(att, summary, now)
            except Exception:
                _logger.error("incident.auto_attach_failed", exc_info=True)
                summary["errors"] += 1
        for group in plan.new_groups:
            try:
                await self._create(group, summary, now)
            except Exception:
                _logger.error("incident.auto_create_failed", exc_info=True)
                summary["errors"] += 1
        _logger.info(
            "incident.correlation_run",
            considered=len(facts),
            created=summary["created"],
            attached=summary["attached"],
            reopened=summary["reopened"],
            conflicts=summary["conflicts"],
        )
        return CorrelationSummary(
            alerts_considered=len(facts),
            alerts_truncated=truncated,
            incidents_created=summary["created"],
            alerts_attached=summary["attached"],
            incidents_reopened=summary["reopened"],
            conflicts=summary["conflicts"],
            errors=summary["errors"],
            left_ungrouped=plan.unmatched,
        )

    # --- create -----------------------------------------------------------------------------
    async def _create(self, group: NewGroup, summary: dict[str, int], now: datetime) -> None:
        alerts = group.alerts
        core = [a for a in alerts if is_core(a, config_from(self._settings))]
        severity = max((a.severity for a in core or alerts), key=lambda x: x.rank)
        priority = DEFAULT_PRIORITY[severity]
        incident_id = ObjectId()
        reference = f"INC-{await self._incidents.next_sequence():04d}"
        oids = [ObjectId(a.id) for a in alerts]
        # Claim the alerts first: a lost race stops here and leaves nothing behind.
        try:
            batch = await self._links.link_many(
                incident_id,
                reference,
                oids,
                linked_by=SYSTEM,
                max_total=MAX_ALERTS_PER_INCIDENT,
                method="auto",
                reasons={ObjectId(k): reason_doc(v) for k, v in group.reasons.items()},
            )
        except ConflictError:
            summary["conflicts"] += 1
            return
        ips = sorted({ip for a in alerts for ip in a.ips})[:MAX_ENTITIES]
        users = sorted({u for a in alerts for u in a.users})[:MAX_ENTITIES]
        rules = sorted({a.rule_name for a in alerts})
        document: Document = {
            "_id": incident_id,
            "reference": reference,
            "title": f"{_headline(alerts)}: {len(alerts)} related alert(s)"[:200],
            "description": (
                f"Grouped automatically from {len(alerts)} alert(s) ({', '.join(rules[:5])}). "
                "See the correlation reasons on each alert. Created by SOC-Lite; review before "
                "acting."
            ),
            "severity": severity.value,
            "severity_rank": severity.rank,
            "auto_severity": severity.value,
            "priority": priority.value,
            "status": IncidentStatus.OPEN.value,
            "assignee_id": None,
            "assignee_username": None,
            "created_by": SYSTEM,
            "created_by_id": None,
            "created_at": now,
            "updated_at": now,
            "resolved_at": None,
            "closed_at": None,
            "resolution": None,
            "closure": None,
            "origin": "auto",
            "entities": {"ips": ips, "users": users},
            "first_alert_at": min(a.first_seen for a in alerts),
            "last_alert_at": max(a.last_seen for a in alerts),
            "related_reference": group.related_reference,
        }
        try:
            await self._incidents.insert(document)
        except BaseException:
            await self._links.unlink_batch(incident_id, batch)
            raise
        summary["created"] += 1
        await self._activity.record_system(
            TargetType.INCIDENT,
            incident_id,
            ActivityKind.CREATED,
            data={
                "alerts": len(alerts),
                "severity": severity.value,
                "priority": priority.value,
                "auto": True,
                "follows": group.related_reference,
            },
        )
        for alert in alerts:
            await self._activity.record_system(
                TargetType.ALERT,
                ObjectId(alert.id),
                ActivityKind.INCIDENT_LINKED,
                data={"incident": reference, "auto": True},
            )
        await self._audit_system(
            AuditAction.INCIDENT_AUTO_CREATE,
            str(incident_id),
            {"reference": reference, "alerts": len(alerts), "severity": severity.value,
             "follows": group.related_reference},
        )  # fmt: skip

    # --- attach -----------------------------------------------------------------------------
    async def _attach(self, att: Attachment, summary: dict[str, int], now: datetime) -> None:
        incident_id = ObjectId(att.incident.id)
        oids = [ObjectId(a.id) for a in att.alerts]
        try:
            batch = await self._links.link_many(
                incident_id,
                att.incident.reference,
                oids,
                linked_by=SYSTEM,
                max_total=MAX_ALERTS_PER_INCIDENT,
                method="auto",
                reasons={ObjectId(k): reason_doc(v) for k, v in att.reasons.items()},
            )
        except ConflictError:
            summary["conflicts"] += 1
            return
        reopened = False
        still_open = False
        try:
            if att.reopen:
                reopened = await self._incidents.update_if_status(
                    incident_id,
                    IncidentStatus.RESOLVED,
                    {
                        "status": IncidentStatus.INVESTIGATING.value,
                        "updated_at": now,
                        "resolved_at": None,
                        "closed_at": None,
                        "resolution": None,
                        "closure": None,
                    },
                )
            # The real closed-incident guard, after the write it protects (see module docstring).
            still_open = await self._incidents.touch_unless_closed(incident_id, now)
        except BaseException:
            await self._links.unlink_batch(incident_id, batch)
            raise
        if not still_open:
            await self._links.unlink_batch(incident_id, batch)
            summary["conflicts"] += 1
            return
        await self._refresh(incident_id, now)
        summary["attached"] += len(att.alerts)
        data: dict[str, Any] = {"alert_ids": [a.id for a in att.alerts], "auto": True}
        await self._activity.record_system(
            TargetType.INCIDENT, incident_id, ActivityKind.ALERT_LINKED, data=data
        )
        for alert in att.alerts:
            await self._activity.record_system(
                TargetType.ALERT,
                ObjectId(alert.id),
                ActivityKind.INCIDENT_LINKED,
                data={"incident": att.incident.reference, "auto": True},
            )
        await self._audit_system(
            AuditAction.INCIDENT_AUTO_LINK,
            att.incident.id,
            {"reference": att.incident.reference, "alerts": len(att.alerts)},
        )
        if reopened:
            summary["reopened"] += 1
            await self._activity.record_system(
                TargetType.INCIDENT,
                incident_id,
                ActivityKind.REOPENED,
                text="New related alert(s) arrived after this incident was resolved.",
                data={"from": "resolved", "to": "investigating", "auto": True},
            )
            await self._audit_system(
                AuditAction.INCIDENT_AUTO_REOPEN,
                att.incident.id,
                {"reference": att.incident.reference, "from": "resolved", "to": "investigating"},
            )

    async def _refresh(self, incident_id: ObjectId, now: datetime) -> None:
        """Recompute entities, alert time range and (escalate-only) severity from the links."""
        link_docs = await self._links.alert_ids_for(incident_id, MAX_ALERTS_PER_INCIDENT)
        docs = await self._alerts.find_by_ids(link_docs)
        facts = [f for d in docs if (f := alert_facts(d)) is not None]
        current = await self._incidents.get(incident_id)
        if not facts or current is None:
            return
        core = [a for a in facts if is_core(a, config_from(self._settings))]
        top = max((a.severity for a in core or facts), key=lambda x: x.rank)
        changes: Document = {
            "entities": {
                "ips": sorted({ip for a in facts for ip in a.ips})[:MAX_ENTITIES],
                "users": sorted({u for a in facts for u in a.users})[:MAX_ENTITIES],
            },
            "first_alert_at": min(a.first_seen for a in facts),
            "last_alert_at": max(a.last_seen for a in facts),
            "updated_at": now,
        }
        auto_sev = current.get("auto_severity")
        if isinstance(auto_sev, str) and top.rank > Severity(auto_sev).rank:
            changes.update(severity=top.value, severity_rank=top.rank, auto_severity=top.value)
        await self._incidents.set_aggregates(
            incident_id,
            changes,
            expected_auto_severity=auto_sev if isinstance(auto_sev, str) else None,
        )

    async def _audit_system(
        self, action: AuditAction, incident_id: str, details: dict[str, Any]
    ) -> None:
        await self._audit.record(
            action,
            AuditOutcome.SUCCESS,
            actor_id=SYSTEM,
            actor_role=SYSTEM,
            target_type="incident",
            target_id=incident_id,
            details=details,
        )


def build_correlation_service(
    settings: Settings,
    database: AsyncDatabase[Document],
    activity: ActivityService,
    audit: AuditService,
) -> IncidentCorrelationService:
    return IncidentCorrelationService(
        settings,
        AlertsRepository(database),
        IncidentsRepository(database),
        IncidentLinks(database),
        CorrelationExclusions(database),
        activity,
        audit,
    )


def make_after_detection_hook(
    service: IncidentCorrelationService,
    lock: asyncio.Lock,
    on_change: Callable[[], None] | None = None,
) -> Callable[[], Awaitable[None]]:
    """The step the scheduled detection loop runs after each detection run. Failures here never
    stop the loop or the detection that preceded it."""

    async def hook() -> None:
        if lock.locked():
            return  # an on-demand run is in flight
        try:
            async with lock:
                summary = await service.run()
            if on_change is not None and (summary.incidents_created or summary.alerts_attached):
                on_change()
        except asyncio.CancelledError:
            raise
        except Exception:
            _logger.error("incident.periodic_correlation_failed", exc_info=True)

    return hook
