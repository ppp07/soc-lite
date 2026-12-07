"""Detection orchestration: rule configuration, evaluation runs and alert persistence.

Nothing here acts on the outside world. A detection becomes an alert document and that is the
whole effect: no blocking, no account changes, no outbound calls (ADR-0003).
"""

import asyncio
import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from bson import ObjectId
from pydantic import ValidationError

from app.common.ids import parse_object_id
from app.common.pagination import decode_cursor, encode_cursor
from app.core.config import Settings
from app.core.errors import NotFoundError, ValidationFailedError
from app.db.client import Document
from app.modules.audit.schemas import AuditAction, AuditOutcome
from app.modules.audit.service import AuditService
from app.modules.detection.mitre import ATTACK_VERSION, mitre_for, unmapped_reason
from app.modules.detection.normalization import (
    NormalizedEvent,
    enrich_geo,
    normalize_event,
    normalize_events,
)
from app.modules.detection.repository import (
    AlertFilter,
    AlertsRepository,
    RuleConfigRepository,
    version_of,
)
from app.modules.detection.rules import ALL_RULES, RULES_BY_KEY
from app.modules.detection.rules.base import (
    MAX_EVIDENCE,
    MAX_LISTED_ENTITIES,
    Detection,
    Rule,
    RuleSkipped,
    ScanProfile,
)
from app.modules.detection.schemas import (
    AlertDetail,
    AlertOut,
    AlertPage,
    AlertStatus,
    RuleOut,
    RuleUpdate,
    RunSummary,
    SkippedRule,
)
from app.modules.detection.windows import bucket_start
from app.modules.events.repository import EventsRepository
from app.modules.events.schemas import Category
from app.modules.events.service import EventsService
from app.modules.geoip import GeoResolver, NullResolver
from app.modules.incidents.links import IncidentLinks
from app.modules.users.schemas import UserRecord

_logger = structlog.get_logger(__name__)

MAX_MERGE_ATTEMPTS = 3  # compare-and-set tries per merge before giving up loudly
MAX_LATE_ENTITIES = 500  # distinct IPs / accounts followed up per late-arrival scan


class AlertMergeConflict(Exception):
    """A merge could not be persisted because the alert kept changing underneath it.

    Raised rather than reported as success; callers count it as a failed detection and the next
    run converges (merges are idempotent).
    """


@dataclass(frozen=True, slots=True)
class EffectiveRule:
    rule: Rule[Any]
    enabled: bool
    params: Any  # validated instance of rule.params_model
    updated_at: datetime | None
    updated_by: str | None


def _params_from_doc(rule: Rule[Any], doc: Document | None) -> Any:
    """Stored overrides validated against the rule's model; defaults if absent or invalid."""
    if doc is not None and isinstance(doc.get("params"), dict):
        try:
            return rule.params_model.model_validate(doc["params"])
        except ValidationError:
            # Schema drift or a hand-edited document: fail safe to the shipped defaults.
            _logger.warning("detection.rule_params_invalid", rule=rule.key)
    return rule.default_params()


def _username_of(doc: Document) -> str | None:
    meta = doc.get("metadata")
    name = meta.get("username") if isinstance(meta, dict) else None
    return name if isinstance(name, str) and name else None


def _opt_datetime(value: object) -> datetime | None:
    return value if isinstance(value, datetime) else None


class RulesService:
    def __init__(self, repository: RuleConfigRepository, audit: AuditService) -> None:
        self._repository = repository
        self._audit = audit

    async def effective(self) -> list[EffectiveRule]:
        docs = {str(d.get("key")): d for d in await self._repository.list_all()}
        return [self._effective(rule, docs.get(rule.key)) for rule in ALL_RULES]

    @staticmethod
    def _effective(rule: Rule[Any], doc: Document | None) -> EffectiveRule:
        enabled = doc.get("enabled") if doc is not None else None
        updated_by = doc.get("updated_by") if doc is not None else None
        return EffectiveRule(
            rule=rule,
            enabled=enabled if isinstance(enabled, bool) else rule.enabled_by_default,
            params=_params_from_doc(rule, doc),
            updated_at=_opt_datetime(doc.get("updated_at")) if doc else None,
            updated_by=updated_by if isinstance(updated_by, str) else None,
        )

    @staticmethod
    def to_out(eff: EffectiveRule) -> RuleOut:
        rule = eff.rule
        return RuleOut(
            key=rule.key,
            name=rule.name,
            description=rule.description,
            enabled=eff.enabled,
            params=eff.params.model_dump(mode="json"),
            default_params=rule.default_params().model_dump(mode="json"),
            params_schema=rule.params_model.model_json_schema(),
            lookback_seconds=int(rule.lookback(eff.params).total_seconds()),
            mitre=list(mitre_for(rule.key)),
            mitre_unmapped_reason=unmapped_reason(rule.key),
            attack_version=ATTACK_VERSION,
            updated_at=eff.updated_at,
            updated_by=eff.updated_by,
        )

    async def list_rules(self) -> list[RuleOut]:
        return [self.to_out(e) for e in await self.effective()]

    async def get_rule(self, key: str) -> RuleOut:
        rule = RULES_BY_KEY.get(key)
        if rule is None:
            raise NotFoundError
        return self.to_out(self._effective(rule, await self._repository.get(key)))

    async def update_rule(
        self,
        key: str,
        update: RuleUpdate,
        *,
        actor: UserRecord,
        ip: str | None,
        request_id: str | None,
    ) -> RuleOut:
        rule = RULES_BY_KEY.get(key)
        if rule is None:
            raise NotFoundError
        if update.enabled is None and update.params is None:
            raise ValidationFailedError("Nothing to update: provide 'enabled' and/or 'params'.")
        current = self._effective(rule, await self._repository.get(key))
        params = current.params
        if update.params is not None:
            try:
                params = rule.params_model.model_validate(
                    {**current.params.model_dump(mode="json"), **update.params}
                )
            except ValidationError as exc:
                # Locations and messages only: submitted values are never echoed back.
                problems = "; ".join(
                    f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()[:5]
                )
                raise ValidationFailedError(f"Invalid params: {problems}") from None
        enabled = current.enabled if update.enabled is None else update.enabled
        await self._repository.upsert(
            key,
            {
                "enabled": enabled,
                "params": params.model_dump(mode="json"),
                "updated_by": actor.id,
                "updated_at": datetime.now(UTC),
            },
        )

        async def audit(action: AuditAction, details: dict[str, Any] | None = None) -> None:
            await self._audit.record(
                action,
                AuditOutcome.SUCCESS,
                actor_id=actor.id,
                actor_role=actor.role.value,
                target_type="detection_rule",
                target_id=key,
                ip=ip,
                request_id=request_id,
                details=details,
            )

        if enabled != current.enabled:
            await audit(AuditAction.RULE_ENABLE if enabled else AuditAction.RULE_DISABLE)
        if params != current.params:
            await audit(
                AuditAction.RULE_PARAMS_UPDATE,
                {"rule": key, "params": params.model_dump(mode="json")},
            )
        return await self.get_rule(key)


def fingerprint_for(detection: Detection) -> str:
    """Stable id of (rule, entity, window bucket): the same attack burst always hashes alike."""
    bucket = bucket_start(detection.first_seen, detection.window)
    raw = f"{detection.rule_key}|{detection.entity_key}|{bucket.isoformat()}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _object_ids(ids: tuple[str, ...] | list[str]) -> list[ObjectId]:
    return [ObjectId(i) for i in ids if ObjectId.is_valid(i)]


def _union(old: object, new: tuple[str, ...]) -> list[str]:
    merged = [*(old if isinstance(old, list) else [])]
    merged.extend(v for v in new if v not in merged)
    return sorted(merged)[:MAX_LISTED_ENTITIES]


def _aware(value: object, fallback: datetime) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    return fallback


def new_alert_document(
    detection: Detection, rule: Rule[Any], params: Any, *, now: datetime
) -> Document:
    return {
        "rule_key": rule.key,
        "rule_name": rule.name,
        "title": detection.title,
        "description": detection.description,
        "severity": detection.severity.value,
        "severity_rank": detection.severity.rank,
        "severity_reason": detection.severity_reason,
        "status": AlertStatus.NEW.value,
        "fingerprint": fingerprint_for(detection),
        "entity_key": detection.entity_key,
        "entities": {"ips": list(detection.ips), "users": list(detection.users)},
        "first_seen": detection.first_seen,
        "last_seen": detection.last_seen,
        "count": detection.count,
        "window_seconds": int(detection.window.total_seconds()),
        "mitre": [m.model_dump() for m in mitre_for(rule.key)],
        "mitre_unmapped_reason": unmapped_reason(rule.key),
        "evidence_event_ids": _object_ids(detection.evidence_event_ids),
        "rule_params": params.model_dump(mode="json"),
        "details": dict(detection.details),
        "created_at": now,
        "updated_at": now,
    }


def merge_changes(existing: Document, detection: Detection, *, now: datetime) -> Document:
    """Fields to update on an open alert when the same activity is seen again. Empty = no-op.

    Counts never double: ``count`` is the max seen, evidence ids are unioned (capped), the time
    range only widens and severity only escalates.
    """
    changes: Document = {}
    first = min(_aware(existing.get("first_seen"), detection.first_seen), detection.first_seen)
    last = max(_aware(existing.get("last_seen"), detection.last_seen), detection.last_seen)
    if first != _aware(existing.get("first_seen"), first):
        changes["first_seen"] = first
    if last != _aware(existing.get("last_seen"), last):
        changes["last_seen"] = last
    old_count = existing.get("count")
    if isinstance(old_count, int) and detection.count > old_count:
        changes["count"] = detection.count
        changes["details"] = dict(detection.details)
        changes["description"] = detection.description
        changes["title"] = detection.title
        old_rank_now = existing.get("severity_rank")
        if isinstance(old_rank_now, int) and detection.severity.rank >= old_rank_now:
            changes["severity_reason"] = detection.severity_reason  # keep it matching the count
    old_ids = existing.get("evidence_event_ids")
    old_list = old_ids if isinstance(old_ids, list) else []
    merged_ids = [
        *old_list,
        *(i for i in _object_ids(detection.evidence_event_ids) if i not in old_list),
    ]
    if len(merged_ids) > len(old_list):
        changes["evidence_event_ids"] = merged_ids[:MAX_EVIDENCE]
    entities = existing.get("entities")
    old_entities = entities if isinstance(entities, dict) else {}
    ips = _union(old_entities.get("ips"), detection.ips)
    users = _union(old_entities.get("users"), detection.users)
    if ips != old_entities.get("ips") or users != old_entities.get("users"):
        changes["entities"] = {"ips": ips, "users": users}
    old_rank = existing.get("severity_rank")
    if isinstance(old_rank, int) and detection.severity.rank > old_rank:
        changes["severity"] = detection.severity.value
        changes["severity_rank"] = detection.severity.rank
        changes["severity_reason"] = detection.severity_reason
    if changes:
        changes["updated_at"] = now
    return changes


class DetectionService:
    def __init__(
        self,
        settings: Settings,
        events: EventsRepository,
        alerts: AlertsRepository,
        rules: RulesService,
        geo: GeoResolver | None = None,
    ) -> None:
        self._settings = settings
        self._events = events
        self._alerts = alerts
        self._rules = rules
        self._geo: GeoResolver = geo if geo is not None else NullResolver()

    async def run(self, now: datetime | None = None) -> RunSummary:
        """Evaluate every enabled rule over recent stored events and persist alerts."""
        now = now or datetime.now(UTC)
        slack = timedelta(seconds=self._settings.detection_lookback_slack_seconds)
        enabled = [e for e in await self._rules.effective() if e.enabled]
        scans: dict[
            tuple[frozenset[Category] | None, timedelta, ScanProfile],
            tuple[list[NormalizedEvent], bool],
        ] = {}
        skipped_rules: list[SkippedRule] = []
        geo_scans: dict[tuple[Any, str], list[NormalizedEvent]] = {}
        truncated = skipped = evaluated = incomplete = 0
        late_ids: set[str] = set()  # distinct late arrivals, however many scans reused them
        summary: dict[str, int] = dict.fromkeys(
            ("detections", "created", "updated", "unchanged", "suppressed", "errors", "failed"), 0
        )
        for eff in enabled:
            span = eff.rule.lookback(eff.params) + slack
            profile = eff.rule.scan_profile
            scan_key = (eff.rule.categories, span, profile)
            if scan_key not in scans and profile is ScanProfile.AUTH_HORIZON:
                events, was_truncated, bad = await self._load_auth_horizon(now, span)
                if was_truncated:
                    truncated += 1
                    _logger.warning("detection.horizon_scan_truncated", span=span.total_seconds())
                scans[scan_key] = (events, was_truncated)
                skipped += bad
                evaluated += len(events)
            if scan_key not in scans:
                docs, was_truncated = await self._events.scan(
                    start=now - span,
                    end=now,
                    categories=eff.rule.categories,
                    limit=self._settings.detection_max_events_per_scan,
                )
                late_docs, late_truncated = await self._late_context(
                    now, span, eff.rule.categories, {str(d["_id"]) for d in docs}
                )
                docs = [*docs, *late_docs]
                late_ids.update(str(d["_id"]) for d in late_docs)
                was_truncated = was_truncated or late_truncated
                if was_truncated:
                    truncated += 1
                    _logger.warning("detection.scan_truncated", span_seconds=span.total_seconds())
                events, bad = normalize_events(docs)
                scans[scan_key] = (events, was_truncated)
                skipped += bad
                evaluated += len(events)
            events, scan_truncated = scans[scan_key]
            if scan_truncated and eff.rule.requires_complete_history:
                # Its baseline lost the oldest events: evaluating would raise false alerts.
                _logger.warning("detection.rule_skipped_incomplete_history", rule=eff.rule.key)
                incomplete += 1
                continue
            if scan_truncated and profile is ScanProfile.AUTH_HORIZON:
                # Partial history distorts distinct-entity counts and ratios: no alerts from it.
                _logger.warning("detection.rule_skipped_truncated_scan", rule=eff.rule.key)
                skipped_rules.append(
                    SkippedRule(
                        rule_key=eff.rule.key,
                        reason="scan_truncated",
                        span_seconds=int(span.total_seconds()),
                        event_limit=self._settings.detection_slow_max_events,
                    )
                )
                continue
            if eff.rule.uses_geo:
                if not self._geo.available:
                    # No database: say so. Never evaluate as if every location were unknown.
                    _logger.warning("detection.rule_skipped_no_geoip", rule=eff.rule.key)
                    skipped_rules.append(
                        SkippedRule(
                            rule_key=eff.rule.key,
                            reason="geoip_unavailable",
                            span_seconds=int(span.total_seconds()),
                        )
                    )
                    continue
                if (scan_key, "geo") not in geo_scans:
                    geo_scans[(scan_key, "geo")] = await asyncio.to_thread(
                        enrich_geo, events, self._geo
                    )
                events = geo_scans[(scan_key, "geo")]
            try:
                if profile is ScanProfile.AUTH_HORIZON:
                    # Pure CPU over up to the event cap: keep it off the event loop.
                    detections = await asyncio.to_thread(eff.rule.evaluate, events, eff.params, now)
                else:
                    detections = eff.rule.evaluate(events, eff.params, now)
            except RuleSkipped as exc:
                _logger.warning("detection.rule_skipped", rule=eff.rule.key, reason=exc.reason)
                skipped_rules.append(
                    SkippedRule(
                        rule_key=eff.rule.key,
                        reason=exc.reason,
                        span_seconds=int(span.total_seconds()),
                    )
                )
                continue
            except Exception:
                # One faulty rule must not stop the others; the failure is logged loudly.
                _logger.error("detection.rule_failed", rule=eff.rule.key, exc_info=True)
                summary["errors"] += 1
                continue
            for detection in detections:
                summary["detections"] += 1
                if eff.rule.uses_geo and self._geo.build_date:
                    # Evidence of how old the location data behind this alert may be.
                    detection.details["geoip_db_build"] = self._geo.build_date
                try:
                    outcome = await self._persist(detection, eff, now)
                except Exception:
                    # One bad detection/alert document must not abort the rest of the run.
                    _logger.error("detection.persist_failed", rule=eff.rule.key, exc_info=True)
                    summary["failed"] += 1
                    continue
                summary[outcome] += 1
        _logger.info(
            "detection.run",
            rules=len(enabled),
            events=evaluated,
            detections=summary["detections"],
            created=summary["created"],
            rule_errors=summary["errors"],
            detection_errors=summary["failed"],
        )
        return RunSummary(
            rules_evaluated=len(enabled) - summary["errors"] - incomplete - len(skipped_rules),
            rule_errors=summary["errors"],
            rules_skipped_incomplete_history=incomplete,
            detection_errors=summary["failed"],
            events_evaluated=evaluated,
            events_skipped_malformed=skipped,
            scans_truncated=truncated,
            detections=summary["detections"],
            alerts_created=summary["created"],
            alerts_updated=summary["updated"],
            alerts_unchanged=summary["unchanged"],
            alerts_suppressed=summary["suppressed"],
            rules_skipped=skipped_rules,
            late_events_evaluated=len(late_ids),
        )

    async def _load_auth_horizon(
        self, now: datetime, span: timedelta
    ) -> tuple[list[NormalizedEvent], bool, int]:
        """Authentication events for the long-horizon rules, streamed under their own cap.

        Returns (events, truncated, malformed). Late-event recovery is not used here: the scan
        already covers the whole horizon by event time, and Batch 2's ``ingested_at`` recovery
        stays capped at ``detection_late_max_age_seconds`` for the original rules.
        """
        limit = self._settings.detection_slow_max_events
        events: list[NormalizedEvent] = []
        bad = seen = 0
        truncated = False
        async for doc in self._events.stream_auth_horizon(
            start=now - span, end=now, limit=limit + 1
        ):
            if seen >= limit:
                truncated = True  # one past the cap exists: the history is incomplete
                break
            seen += 1
            event = normalize_event(doc)
            if event is None:
                bad += 1
            else:
                events.append(event)
        events.sort(key=lambda e: (e.timestamp, e.id))
        return events, truncated, bad

    async def _late_context(
        self,
        now: datetime,
        span: timedelta,
        categories: frozenset[Category] | None,
        loaded: set[str],
    ) -> tuple[list[Document], bool]:
        """Late arrivals older than ``span`` plus the rest of their bursts (same IP / account).

        Rules still window on event time: this only widens *which stored events are loaded*, so
        a forwarder that delivers an hour-old burst now gets it evaluated, deduplicated and
        merged like any other. Bounded by max age, a separate event cap and an entity cap.
        """
        s = self._settings
        max_age = timedelta(seconds=s.detection_late_max_age_seconds)
        if max_age <= timedelta(0) or max_age <= span:
            return [], False
        late, truncated = await self._events.scan_late(
            ingested_since=now - timedelta(seconds=s.detection_late_ingest_window_seconds),
            oldest=now - max_age,
            before=now - span,
            categories=categories,
            limit=s.detection_max_events_per_scan,
        )
        if not late:
            return [], truncated
        ips = sorted({str(d["source_ip"]) for d in late if d.get("source_ip")})
        users = sorted({u for d in late if (u := _username_of(d))})
        if len(ips) > MAX_LATE_ENTITIES or len(users) > MAX_LATE_ENTITIES:
            truncated = True  # report it; the busiest-by-recency entities are kept below
        times = [_aware(d.get("timestamp"), now) for d in late]
        related, rel_truncated = await self._events.scan_related(
            start=min(times) - span,
            end=max(times) + span,
            categories=categories,
            source_ips=ips[:MAX_LATE_ENTITIES],
            usernames=users[:MAX_LATE_ENTITIES],
            limit=s.detection_max_events_per_scan,
        )
        merged = {str(d["_id"]): d for d in [*late, *related] if str(d["_id"]) not in loaded}
        return list(merged.values()), truncated or rel_truncated

    async def _persist(self, detection: Detection, eff: EffectiveRule, now: datetime) -> str:
        return await persist_detection(
            self._alerts,
            detection,
            lambda: new_alert_document(detection, eff.rule, eff.params, now=now),
            now=now,
        )


async def persist_detection(
    alerts: AlertsRepository,
    detection: Detection,
    make_document: Callable[[], Document],
    *,
    now: datetime,
    refresh: Document | None = None,
) -> str:
    """Create the alert, or fold the detection into the existing one for this window.

    ``refresh`` (ML alerts only: ``{"ml": {...}}``) is the explanation that belongs to this
    detection's score. On a merge the explanation (title, description, details, severity reason
    and the ``ml`` subdocument) moves together and only to a *stronger* score; a weaker or equal
    rescore still merges its count, evidence and time range but never overwrites the stronger
    explanation. Rule alerts pass nothing and merge exactly as before.

    Shared by the rule engine and the ML scorer so both deduplicate, merge and respect closed
    alerts identically. Returns one of ``created``, ``updated``, ``unchanged`` (already recorded,
    nothing new) or ``suppressed`` (the matching alert was closed by an analyst: not re-raised).
    """
    existing = await alerts.find_merge_target(
        detection.rule_key,
        detection.entity_key,
        seen_from=detection.first_seen - detection.window,
        seen_to=detection.last_seen + detection.window,
    )
    if existing is None:
        if await alerts.insert(make_document()) is not None:
            return "created"
        # Lost a race with another run (same fingerprint): fold into that alert instead.
        existing = await alerts.get_by_fingerprint(fingerprint_for(detection))
        if existing is None:  # pragma: no cover - deleted between the two calls
            return "unchanged"
    for attempt in range(1, MAX_MERGE_ATTEMPTS + 1):
        if not _is_open(existing.get("status")):
            return "suppressed"
        changes = merge_changes(existing, detection, now=now)
        if refresh is not None:
            changes = _keep_explanation_consistent(existing, detection, changes, refresh, now=now)
        if not changes:
            return "unchanged"
        oid = existing["_id"]
        assert isinstance(oid, ObjectId)  # noqa: S101
        if await alerts.update_open(oid, changes, version_of(existing)):
            return "updated"
        # Closed, or merged by another worker since we read it: our changes were computed from
        # a stale copy and must not be written. Re-read the latest and recompute.
        _logger.info("detection.merge_conflict", attempt=attempt)
        latest = await alerts.get(oid)
        if latest is None:  # pragma: no cover - alerts are never deleted
            break
        existing = latest
    if not _is_open(existing.get("status")):
        return "suppressed"  # it closed during the final attempt: nothing is owed
    raise AlertMergeConflict(
        f"alert merge not persisted after {MAX_MERGE_ATTEMPTS} attempts (concurrent updates)"
    )


_EXPLANATION_FIELDS = ("title", "description", "details", "severity_reason")


def _score_of(ml: object) -> float | None:
    value = ml.get("anomaly_score") if isinstance(ml, dict) else None
    return float(value) if isinstance(value, int | float) and not isinstance(value, bool) else None


def _keep_explanation_consistent(
    existing: Document, detection: Detection, changes: Document, refresh: Document, *, now: datetime
) -> Document:
    """ML merges: the explanation follows the strongest score seen, as one unit."""
    kept = {k: v for k, v in changes.items() if k not in _EXPLANATION_FIELDS}
    new_score = _score_of(refresh.get("ml"))
    old_score = _score_of(existing.get("ml"))
    old_rank = existing.get("severity_rank")
    stronger = new_score is not None and (old_score is None or new_score > old_score)
    if stronger and isinstance(old_rank, int) and detection.severity.rank < old_rank:
        stronger = False  # never describe a lower severity than the alert carries
    if stronger:
        kept.update(
            title=detection.title,
            description=detection.description,
            details=dict(detection.details),
            severity_reason=detection.severity_reason,
            **refresh,
        )
    if not set(kept) - {"updated_at"}:
        return {}  # only the timestamp would change: nothing new to record
    kept["updated_at"] = now
    return kept


def _is_open(status: object) -> bool:
    """Unknown or malformed statuses count as closed: never modify what we don't understand."""
    try:
        return isinstance(status, str) and AlertStatus(status).is_open
    except ValueError:
        _logger.warning("detection.unknown_alert_status")
        return False


def _alert_out(doc: Document, link: Document | None = None) -> AlertOut:
    return AlertOut.model_validate(_public_alert(doc, link))


def _public_alert(doc: Document, link: Document | None = None) -> Document:
    """Explicit allow-list: fingerprint, severity_rank, entity_key etc. never leak."""
    fields = (
        "rule_key", "rule_name", "title", "description", "severity", "severity_reason",
        "status", "first_seen", "last_seen", "count", "entities", "mitre",
        "mitre_unmapped_reason", "created_at", "updated_at",
    )  # fmt: skip
    ids = doc.get("evidence_event_ids")
    assignee_id, assignee_name = doc.get("assignee_id"), doc.get("assignee_username")
    resolution = doc.get("resolution")
    return {
        "id": str(doc["_id"]),
        **{f: doc.get(f) for f in fields},
        "source": doc.get("source") or "rule",
        "evidence_event_ids": [str(i) for i in ids] if isinstance(ids, list) else [],
        "assignee": (
            {"id": assignee_id, "username": assignee_name}
            if isinstance(assignee_id, str) and isinstance(assignee_name, str)
            else None
        ),
        "acknowledged_at": doc.get("acknowledged_at"),
        "acknowledged_by": doc.get("acknowledged_by"),
        "resolution": resolution if isinstance(resolution, dict) else None,
        "incident": (
            {"id": str(link["incident_id"]), "reference": link.get("incident_reference")}
            if link is not None
            else None
        ),
    }


class AlertsService:
    def __init__(
        self, alerts: AlertsRepository, events: EventsService, links: IncidentLinks
    ) -> None:
        self._alerts = alerts
        self._events = events
        self._links = links

    async def search(
        self, flt: AlertFilter, *, limit: int, cursor: str | None, ascending: bool
    ) -> AlertPage:
        after = decode_cursor(cursor, ascending=ascending) if cursor else None
        docs = await self._alerts.find_page(flt, limit=limit + 1, ascending=ascending, after=after)
        page, has_more = docs[:limit], len(docs) > limit
        next_cursor = None
        if has_more and page:
            last = page[-1]
            oid, created = last["_id"], last["created_at"]
            assert isinstance(oid, ObjectId)  # noqa: S101
            assert isinstance(created, datetime)  # noqa: S101
            next_cursor = encode_cursor(created, oid, ascending=ascending)
        ids = [d["_id"] for d in page if isinstance(d["_id"], ObjectId)]
        links = await self._links.linked_among(ids) if ids else {}
        items = [_alert_out(d, links.get(d["_id"])) for d in page]  # type: ignore[call-overload]
        return AlertPage(items=items, next_cursor=next_cursor)

    async def get_many(self, ids: list[ObjectId]) -> list[AlertOut]:
        """Alerts (with their incident link) in the order requested; unknown ids are absent."""
        if not ids:
            return []
        docs = {d["_id"]: d for d in await self._alerts.find_by_ids(ids)}
        links = await self._links.linked_among(ids)
        return [_alert_out(docs[i], links.get(i)) for i in ids if i in docs]

    async def get_alert(self, alert_id: str) -> AlertDetail:
        oid = parse_object_id(alert_id)
        doc = await self._alerts.get(oid)
        if doc is None:
            raise NotFoundError
        link = (await self._links.linked_among([oid])).get(oid)
        ids = doc.get("evidence_event_ids")
        evidence = await self._events.get_many(
            [i for i in ids if isinstance(i, ObjectId)] if isinstance(ids, list) else []
        )
        return AlertDetail.model_validate(
            {
                **_public_alert(doc, link),
                "window_seconds": doc.get("window_seconds"),
                "rule_params": doc.get("rule_params") or {},
                "details": doc.get("details") or {},
                "ml": doc.get("ml") if isinstance(doc.get("ml"), dict) else None,
                "evidence": [e.model_dump() for e in evidence],
            }
        )
