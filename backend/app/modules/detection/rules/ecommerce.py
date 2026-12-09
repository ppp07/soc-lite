"""E-commerce rules (Day 24): behaviour reported by the APORIA storefront, grouped per account.

APORIA identifies an account only by a keyed pseudonymous handle in ``metadata.username``
(``acct-<16 hex>``); it never sends an email address. These rules therefore group by that handle,
so one customer's events never merge with another's, and fall back to the source IP for events that
carry no account (for example an unauthenticated call). They read only normalized fields:
``action``, ``username``, ``source_ip``, ``source_app`` and ``reason``. Nothing else from the
event is trusted.

Each rule fires on a *pattern* (a count within a window), never on a single ordinary event: a failed
payment, a mistyped URL or one refused request is normal shopping or support traffic. Events that
are only stored (registration, verification, admin changes, connectivity checks) have no rule on
purpose; see docs/ecommerce-detection-coverage.md.
"""

from collections.abc import Sequence
from datetime import datetime, timedelta
from itertools import groupby
from typing import ClassVar

from app.modules.detection.normalization import NormalizedEvent
from app.modules.detection.rules.base import (
    Detection,
    Rule,
    RuleParams,
    WindowSeconds,
    cap_ids,
    distinct_sorted,
)
from app.modules.detection.severity import SeverityPolicy, policy
from app.modules.detection.windows import find_bursts
from app.modules.events.schemas import Category, Severity


class EcommerceParams(RuleParams):
    window_seconds: WindowSeconds = 600
    severity: SeverityPolicy


def _subject(event: NormalizedEvent) -> tuple[str, str]:
    """(entity key, label) of who the event is about: the account handle, else the source IP."""
    if event.username:
        return f"acct:{event.username}", f"account {event.username}"
    return f"ip:{event.source_ip}", f"address {event.source_ip}"


class _PerSubjectBurst(Rule[EcommerceParams]):
    params_model = EcommerceParams
    actions: ClassVar[frozenset[str]]
    noun: ClassVar[str]
    summary: ClassVar[str]

    def matches(self, event: NormalizedEvent) -> bool:
        return event.action in self.actions

    def lookback(self, params: EcommerceParams) -> timedelta:
        return timedelta(seconds=params.window_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: EcommerceParams, now: datetime
    ) -> list[Detection]:
        _ = now
        window = timedelta(seconds=params.window_seconds)
        threshold = params.severity.tiers[0].min_count
        selected = sorted(
            ((_subject(e), e) for e in events if self.matches(e)),
            key=lambda pair: (pair[0][0], pair[1].timestamp, pair[1].id),
        )
        out: list[Detection] = []
        for (entity, label), grouped in groupby(selected, key=lambda pair: pair[0]):
            group = [e for _, e in grouped]
            for burst in find_bursts([e.timestamp for e in group], window, threshold):
                hits = group[burst.start : burst.stop]
                classified = params.severity.classify(len(hits), noun=self.noun)
                if classified is None:  # pragma: no cover - a burst implies the first tier
                    continue
                severity, reason = classified
                ips = distinct_sorted([e.source_ip for e in hits])
                apps = distinct_sorted([e.source_app for e in hits])
                users = distinct_sorted([e.username for e in hits])
                out.append(
                    Detection(
                        rule_key=self.key,
                        entity_key=entity,
                        title=f"{len(hits)} {self.summary} for {label}",
                        description=(
                            f"{len(hits)} {self.noun} for {label} between "
                            f"{hits[0].timestamp.isoformat()} and {hits[-1].timestamp.isoformat()} "
                            f"(window {params.window_seconds}s) from {len(ips)} address(es). "
                            f"{self.advice}"
                        ),
                        severity=severity,
                        severity_reason=reason,
                        first_seen=hits[0].timestamp,
                        last_seen=hits[-1].timestamp,
                        count=len(hits),
                        window=window,
                        ips=ips,
                        users=users,
                        evidence_event_ids=cap_ids(hits),
                        details={
                            "subject": entity.split(":", 1)[0],
                            "distinct_ips": len(ips),
                            "source_apps": ",".join(apps),
                        },
                    )
                )
        return out

    advice: ClassVar[str] = ""


class CheckoutFailureBurst(_PerSubjectBurst):
    key = "ecommerce.checkout_failure_burst"
    name = "Repeated checkout failures"
    description = (
        "One account failing to place an order several times within a short window "
        "(APORIA action checkout_failed). One or two failures are ordinary (a price changed, an "
        "item sold out); a run of them can be card or price probing, or a scripted client."
    )
    categories = frozenset({Category.OTHER})
    actions = frozenset({"checkout_failed"})
    noun = "failed checkouts"
    summary = "failed checkouts"
    advice = (
        "Review the account's recent orders and the failure reasons (metadata.reason), and check "
        "whether the same address is failing for other accounts."
    )

    def default_params(self) -> EcommerceParams:
        return EcommerceParams(
            window_seconds=600,
            severity=policy((3, Severity.LOW), (6, Severity.MEDIUM), (12, Severity.HIGH)),
        )


class CheckoutFlagged(_PerSubjectBurst):
    key = "ecommerce.checkout_flagged"
    name = "Checkout flagged by the storefront"
    description = (
        "APORIA's own checks flagged an order (action checkout_flagged), for example a large first "
        "order from a brand-new account. Flags whose reason is repeated_failures are excluded: "
        "that behaviour is detected from the underlying failures by "
        "ecommerce.checkout_failure_burst, so one episode is not reported twice."
    )
    categories = frozenset({Category.OTHER})
    actions = frozenset({"checkout_flagged"})
    noun = "checkout flags"
    summary = "checkout flags"
    advice = (
        "Verify the order with the customer or hold fulfilment pending review. Nothing is "
        "blocked automatically."
    )

    def matches(self, event: NormalizedEvent) -> bool:
        return super().matches(event) and event.reason != "repeated_failures"

    def default_params(self) -> EcommerceParams:
        return EcommerceParams(
            window_seconds=1800,
            severity=policy((1, Severity.MEDIUM), (3, Severity.HIGH)),
        )


class InventoryManipulation(_PerSubjectBurst):
    key = "ecommerce.inventory_manipulation"
    name = "Repeated impossible cart quantities"
    description = (
        "Cart requests with quantities the storefront cannot produce (fractions, negatives, "
        "above the per-line limit; APORIA action inventory_manipulation_attempt). The shop UI "
        "never "
        "sends these, so repetition indicates hand-made requests probing stock or price logic."
    )
    categories = frozenset({Category.OTHER})
    actions = frozenset({"inventory_manipulation_attempt"})
    noun = "inventory manipulation attempts"
    summary = "inventory manipulation attempts"
    advice = "Inspect the account's cart and order history; the requests were refused by APORIA."

    def default_params(self) -> EcommerceParams:
        return EcommerceParams(
            window_seconds=600,
            severity=policy((2, Severity.LOW), (5, Severity.MEDIUM), (15, Severity.HIGH)),
        )


class OrderTransitionAbuse(_PerSubjectBurst):
    key = "ecommerce.order_transition_abuse"
    name = "Repeated rejected order-status changes"
    description = (
        "Several order status changes refused within a short window (APORIA action "
        "order_transition_rejected): illegal transitions, or a customer attempting a staff-only "
        "change. A single refusal is usually a stale page or a double click."
    )
    categories = frozenset({Category.OTHER})
    actions = frozenset({"order_transition_rejected"})
    noun = "rejected order-status changes"
    summary = "rejected order-status changes"
    advice = "Check whether the account is a customer or staff member and review the order history."

    def default_params(self) -> EcommerceParams:
        return EcommerceParams(
            window_seconds=600,
            severity=policy((3, Severity.LOW), (6, Severity.MEDIUM), (15, Severity.HIGH)),
        )


class AdminAccessAbuse(_PerSubjectBurst):
    key = "ecommerce.admin_access_abuse"
    name = "Repeated refused administrative access"
    description = (
        "An account or address repeatedly refused on administrative pages or actions (APORIA "
        "actions admin_access_denied and admin_action_denied). Customers have no reason to request "
        "these; repetition suggests probing for an administrative interface or privilege misuse. "
        "access.repeated_denied covers the same events per source address at a much higher volume."
    )
    categories = frozenset({Category.WEB})
    actions = frozenset({"admin_access_denied", "admin_action_denied"})
    noun = "refused administrative requests"
    summary = "refused administrative requests"
    advice = (
        "Confirm the account's role, review its other recent activity, and consider reviewing "
        "or resetting its credentials. Nothing is locked automatically."
    )

    def default_params(self) -> EcommerceParams:
        return EcommerceParams(
            window_seconds=600,
            severity=policy((3, Severity.MEDIUM), (10, Severity.HIGH)),
        )


class ResourceAccessProbing(_PerSubjectBurst):
    key = "ecommerce.resource_access_probing"
    name = "Repeated access to other customers' records"
    description = (
        "An account repeatedly requesting orders or addresses that belong to someone else (APORIA "
        "action customer_resource_access_denied). APORIA only reports ids that exist under another "
        "account, so each event is a real foreign-record request: enumeration of identifiers."
    )
    categories = frozenset({Category.WEB})
    actions = frozenset({"customer_resource_access_denied"})
    noun = "requests for other customers' records"
    summary = "requests for other customers' records"
    advice = "Review the account and the addresses used; the records were not disclosed."

    def default_params(self) -> EcommerceParams:
        return EcommerceParams(
            window_seconds=600,
            severity=policy((3, Severity.MEDIUM), (10, Severity.HIGH)),
        )


class AuthRateLimitAbuse(_PerSubjectBurst):
    key = "ecommerce.auth_rate_limit_abuse"
    name = "Repeated authentication rate limiting"
    description = (
        "One source repeatedly hitting APORIA's authentication rate limiter (action "
        "auth_rate_limited, HTTP 429): automated sign-in guessing, account creation or "
        "password-reset "
        "spam. It also covers endpoints that raise no failed-login events. One refusal is a "
        "user retrying too fast."
    )
    categories = frozenset({Category.WEB})
    actions = frozenset({"auth_rate_limited"})
    noun = "authentication rate-limit refusals"
    summary = "authentication rate-limit refusals"
    advice = "Review sign-in, registration and password-reset activity from this address."

    def default_params(self) -> EcommerceParams:
        return EcommerceParams(
            window_seconds=600,
            severity=policy((3, Severity.LOW), (10, Severity.MEDIUM), (30, Severity.HIGH)),
        )
