"""Rule registry. Adding a rule = write the class, add it here, map (or explain) it in mitre.py."""

from typing import Any

from app.modules.detection.rules.auth_failures import (
    BruteForce,
    RepeatedFailedLogin,
    SuccessAfterFailures,
)
from app.modules.detection.rules.auth_sources import MultipleSourceIps, UnusualSourceIp
from app.modules.detection.rules.base import Detection, Rule, RuleParams
from app.modules.detection.rules.ecommerce import (
    AdminAccessAbuse,
    AuthRateLimitAbuse,
    CheckoutFailureBurst,
    CheckoutFlagged,
    InventoryManipulation,
    OrderTransitionAbuse,
    ResourceAccessProbing,
)
from app.modules.detection.rules.geo_auth import ImpossibleTravel, NewCountryLogin
from app.modules.detection.rules.slow_auth import (
    DistributedBruteForce,
    PasswordSpray,
    SlowBruteForce,
)
from app.modules.detection.rules.volume import HighVolume, RepeatedDenied
from app.modules.detection.rules.web import NotFoundScan, ServerErrors, SuspiciousRequests

ALL_RULES: tuple[Rule[Any], ...] = (
    RepeatedFailedLogin(),
    BruteForce(),
    SuccessAfterFailures(),
    MultipleSourceIps(),
    UnusualSourceIp(),
    HighVolume(),
    RepeatedDenied(),
    SlowBruteForce(),
    PasswordSpray(),
    DistributedBruteForce(),
    SuspiciousRequests(),
    NotFoundScan(),
    ServerErrors(),
    NewCountryLogin(),
    ImpossibleTravel(),
    CheckoutFailureBurst(),
    CheckoutFlagged(),
    InventoryManipulation(),
    OrderTransitionAbuse(),
    AdminAccessAbuse(),
    ResourceAccessProbing(),
    AuthRateLimitAbuse(),
)
RULES_BY_KEY: dict[str, Rule[Any]] = {rule.key: rule for rule in ALL_RULES}

__all__ = ["ALL_RULES", "RULES_BY_KEY", "Detection", "Rule", "RuleParams"]
