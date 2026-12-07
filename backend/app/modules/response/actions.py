"""The simulated action registry (ADR-0019, building on ADR-0003).

Every action here is a *pure function* from validated parameters and an in-memory context to a
result dictionary. A handler cannot do anything else: it receives no database, network, clock or
filesystem handle, and this module may import only an allow-listed set of standard-library and
pydantic modules (enforced by a test). The engine, not the handler, stamps every result with
``simulated: true`` and ``real_world_effect: "none"`` and rejects a handler that tries to set
those keys itself, so a result can never claim to be anything but a simulation.

The registry is a closed, module-level mapping: there is no registration API, no plug-in loading,
no dynamic import and no action that takes a command, script, URL or path. Parameters are typed
and bounded (addresses parsed as addresses, names matched against a conservative pattern,
messages chosen from a fixed set of templates plus a short plain-text note), so a user-supplied
value is only ever data that is echoed back as text.
"""

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

MAX_TARGETS = 20
MAX_RESULT_ENTRIES = 50

AccountName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")]
HostName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,61}[A-Za-z0-9])?$")
]


class ActionType(StrEnum):
    BLOCK_IP = "block_ip"
    DISABLE_ACCOUNT = "disable_account"
    ISOLATE_ENDPOINT = "isolate_endpoint"
    COLLECT_EVIDENCE = "collect_evidence"
    NOTIFY_ANALYST = "notify_analyst"


class ActionFailed(Exception):
    """A step could not be simulated (for example no target was available). Message is shown."""


@dataclass(frozen=True, slots=True)
class SimContext:
    """Everything a handler may know. Plain data, built by the service before any step runs."""

    execution_reference: str
    incident_reference: str
    incident_title: str
    severity: str
    status: str
    assignee: str | None
    ips: tuple[str, ...]
    users: tuple[str, ...]
    alerts: tuple[dict[str, Any], ...]  # id, title, rule_key, severity, status, first/last_seen
    evidence_event_count: int
    now: datetime


# --- parameters --------------------------------------------------------------------------------


class _Params(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _parse_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        msg = "not a valid IP address"
        raise ValueError(msg) from None


class BlockIpParams(_Params):
    target: Literal["incident_ips", "explicit"] = "incident_ips"
    ips: list[str] = Field(default_factory=list, max_length=MAX_TARGETS)
    duration_minutes: int = Field(default=60, ge=5, le=10_080)

    @model_validator(mode="after")
    def _check(self) -> "BlockIpParams":
        if self.target == "explicit":
            if not self.ips:
                msg = "explicit targets need at least one IP address"
                raise ValueError(msg)
            object.__setattr__(self, "ips", [_parse_ip(ip) for ip in self.ips])
        elif self.ips:
            msg = "ips must be empty when the target is the incident's IPs"
            raise ValueError(msg)
        return self


class DisableAccountParams(_Params):
    target: Literal["incident_users", "explicit"] = "incident_users"
    accounts: list[AccountName] = Field(default_factory=list, max_length=MAX_TARGETS)

    @model_validator(mode="after")
    def _check(self) -> "DisableAccountParams":
        if (self.target == "explicit") != bool(self.accounts):
            msg = "accounts are required for explicit targets and must be empty otherwise"
            raise ValueError(msg)
        return self


class IsolateEndpointParams(_Params):
    target: Literal["incident_ips", "explicit"] = "incident_ips"
    hosts: list[HostName] = Field(default_factory=list, max_length=MAX_TARGETS)

    @model_validator(mode="after")
    def _check(self) -> "IsolateEndpointParams":
        if (self.target == "explicit") != bool(self.hosts):
            msg = "hosts are required for explicit targets and must be empty otherwise"
            raise ValueError(msg)
        return self


class CollectEvidenceParams(_Params):
    max_alerts: int = Field(default=20, ge=1, le=MAX_RESULT_ENTRIES)


class NotifyParams(_Params):
    channel: Literal["in_app", "email", "chat"] = "in_app"
    template: Literal["incident_summary", "containment_review", "escalation"] = "incident_summary"
    note: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] | None = None

    @model_validator(mode="after")
    def _plain_text(self) -> "NotifyParams":
        if self.note is not None and any(not (c.isprintable() or c == " ") for c in self.note):
            msg = "note must be plain text without control characters"
            raise ValueError(msg)
        return self


# --- handlers ---------------------------------------------------------------------------------


def _protected(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Why an address must never be blocked (a real tool would refuse it too), or None."""
    if ip.is_loopback:
        return "loopback address"
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_link_local:
        return "link-local address"
    private = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("fc00::/7"),
    )
    if any(ip.version == net.version and ip in net for net in private):
        return "private (internal) address"
    return None


def _block_ip(params: BlockIpParams, ctx: SimContext) -> dict[str, Any]:
    targets = list(ctx.ips) if params.target == "incident_ips" else params.ips
    targets = list(dict.fromkeys(targets))[:MAX_TARGETS]
    if not targets:
        msg = "No source IP addresses were available to block."
        raise ActionFailed(msg)
    entries: list[dict[str, Any]] = []
    for raw in targets:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            entries.append(
                {"ip": raw[:64], "outcome": "not_blockable", "reason": "invalid address"}
            )
            continue
        reason = _protected(ip)
        entry: dict[str, Any] = {"ip": str(ip), "outcome": "would_block"}
        if reason:
            entry = {"ip": str(ip), "outcome": "not_blockable", "reason": reason}
        entries.append(entry)
    would = sum(1 for e in entries if e["outcome"] == "would_block")
    return {
        "summary": f"Simulated: would block {would} of {len(entries)} source IP address(es) "
        f"for {params.duration_minutes} minutes.",
        "duration_minutes": params.duration_minutes,
        "entries": entries,
        "would_block": would,
        "reversible": True,
    }


def _disable_account(params: DisableAccountParams, ctx: SimContext) -> dict[str, Any]:
    targets = list(ctx.users) if params.target == "incident_users" else list(params.accounts)
    targets = list(dict.fromkeys(targets))[:MAX_TARGETS]
    if not targets:
        msg = "No account names were available to disable."
        raise ActionFailed(msg)
    return {
        "summary": f"Simulated: would disable {len(targets)} account(s) and revoke their sessions.",
        "entries": [{"account": a[:64], "outcome": "would_disable"} for a in targets],
        "would_disable": len(targets),
        "reversible": True,
    }


def _isolate_endpoint(params: IsolateEndpointParams, ctx: SimContext) -> dict[str, Any]:
    targets = list(ctx.ips) if params.target == "incident_ips" else list(params.hosts)
    targets = list(dict.fromkeys(targets))[:MAX_TARGETS]
    if not targets:
        msg = "No endpoints were available to isolate."
        raise ActionFailed(msg)
    return {
        "summary": f"Simulated: would isolate {len(targets)} endpoint(s) from the network.",
        "entries": [{"endpoint": h[:64], "outcome": "would_isolate"} for h in targets],
        "would_isolate": len(targets),
        "reversible": True,
    }


def _collect_evidence(params: CollectEvidenceParams, ctx: SimContext) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    rules: dict[str, int] = {}
    for alert in ctx.alerts:
        by_severity[str(alert["severity"])] = by_severity.get(str(alert["severity"]), 0) + 1
        rules[str(alert["rule_key"])] = rules.get(str(alert["rule_key"]), 0) + 1
    return {
        "summary": f"Summarised {len(ctx.alerts)} linked alert(s) and "
        f"{ctx.evidence_event_count} referenced event(s). No raw log content is copied.",
        "alert_count": len(ctx.alerts),
        "evidence_event_count": ctx.evidence_event_count,
        "alerts_by_severity": dict(sorted(by_severity.items())),
        "rules": dict(sorted(rules.items())),
        "source_ips": list(ctx.ips[:MAX_RESULT_ENTRIES]),
        "accounts": list(ctx.users[:MAX_RESULT_ENTRIES]),
        "alerts": [dict(a) for a in ctx.alerts[: params.max_alerts]],
    }


_TEMPLATES = {
    "incident_summary": "Incident {ref} ({severity}, {status}) has {n} linked alert(s): {title}",
    "containment_review": "Review proposed containment for {ref} ({severity}): {title}",
    "escalation": "Escalation: {ref} ({severity}) needs senior review: {title}",
}


def _notify(params: NotifyParams, ctx: SimContext) -> dict[str, Any]:
    message = _TEMPLATES[params.template].format(
        ref=ctx.incident_reference,
        severity=ctx.severity,
        status=ctx.status,
        n=len(ctx.alerts),
        title=ctx.incident_title[:120],
    )
    if params.note:
        message = f"{message}. Note: {params.note}"
    recipients = [ctx.assignee] if ctx.assignee else ["on-call analysts (simulated roster)"]
    return {
        "summary": f"Simulated: would notify {', '.join(recipients)} via {params.channel}. "
        "No message was sent.",
        "channel": params.channel,
        "template": params.template,
        "message": message,
        "recipients": recipients,
        "delivered": False,
    }


ModelClass = type[BaseModel]


@dataclass(frozen=True, slots=True)
class ActionSpec:
    type: ActionType
    label: str
    description: str
    params_model: ModelClass
    handler: Callable[[Any, SimContext], dict[str, Any]]
    impactful: bool  # would change something in the real world: always needs human approval


# Closed registry. Adding an action means editing this table in a reviewed change (ADR-0019).
ACTIONS: dict[ActionType, ActionSpec] = {
    ActionType.BLOCK_IP: ActionSpec(
        ActionType.BLOCK_IP, "Block suspicious IP",
        "Simulate adding source IP addresses to a block list for a period.",
        BlockIpParams, _block_ip, True,
    ),
    ActionType.DISABLE_ACCOUNT: ActionSpec(
        ActionType.DISABLE_ACCOUNT, "Disable compromised account",
        "Simulate disabling accounts and revoking their sessions.",
        DisableAccountParams, _disable_account, True,
    ),
    ActionType.ISOLATE_ENDPOINT: ActionSpec(
        ActionType.ISOLATE_ENDPOINT, "Isolate endpoint",
        "Simulate cutting an endpoint off from the network.",
        IsolateEndpointParams, _isolate_endpoint, True,
    ),
    ActionType.COLLECT_EVIDENCE: ActionSpec(
        ActionType.COLLECT_EVIDENCE, "Collect evidence summary",
        "Summarise the incident's alerts and entities from data SOC-Lite already holds.",
        CollectEvidenceParams, _collect_evidence, False,
    ),
    ActionType.NOTIFY_ANALYST: ActionSpec(
        ActionType.NOTIFY_ANALYST, "Notify analyst",
        "Generate a notification from a fixed template. Nothing is sent outside SOC-Lite.",
        NotifyParams, _notify, False,
    ),
}  # fmt: skip

RESERVED_RESULT_KEYS = frozenset({"simulated", "real_world_effect", "action"})
MAX_RESULT_BYTES = 20_000


def normalize_params(action: ActionType, params: dict[str, Any]) -> dict[str, Any]:
    """Validated, normalized parameters (unknown keys are errors). Raises ValueError."""
    model = ACTIONS[action].params_model.model_validate(params)
    return model.model_dump(mode="json")


def simulate(action: ActionType, params: dict[str, Any], ctx: SimContext) -> dict[str, Any]:
    """Run one simulated action and stamp the result. The only way a handler is ever called."""
    spec = ACTIONS[action]
    parsed = spec.params_model.model_validate(params)
    output = spec.handler(parsed, ctx)
    if RESERVED_RESULT_KEYS & output.keys():
        msg = "an action handler tried to set a reserved result key"
        raise ActionFailed(msg)
    result = {"simulated": True, "real_world_effect": "none", "action": action.value, **output}
    if len(repr(result)) > MAX_RESULT_BYTES:
        msg = "The simulated result was too large to record."
        raise ActionFailed(msg)
    return result


def describe_actions() -> list[dict[str, Any]]:
    """The catalog as plain data (for the API and the editor). Parameter shapes are JSON Schema."""
    return [
        {
            "type": spec.type,
            "label": spec.label,
            "description": spec.description,
            "impactful": spec.impactful,
            "params_schema": spec.params_model.model_json_schema(),
        }
        for spec in ACTIONS.values()
    ]
