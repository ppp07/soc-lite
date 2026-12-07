"""MITRE ATT&CK mapping metadata, kept apart from detection logic (ADR-0007, ADR-0009).

Rules reference entries here by rule key only; nothing in this module imports a rule. Rules
with no appropriate technique are listed in ``UNMAPPED`` with the reason, rather than forced
onto a technique. IDs were checked against https://attack.mitre.org (Enterprise ATT&CK v20.1).
"""

from pydantic import BaseModel, ConfigDict, Field

ATTACK_VERSION = "20.1"
ATTACK_DOMAIN = "enterprise-attack"


class MitreMapping(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tactic_id: str = Field(pattern=r"^TA\d{4}$")
    tactic: str
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    technique: str
    explanation: str


_CREDENTIAL_ACCESS = ("TA0006", "Credential Access")
_INITIAL_ACCESS = ("TA0001", "Initial Access")
_RECONNAISSANCE = ("TA0043", "Reconnaissance")


def _m(tactic: tuple[str, str], technique_id: str, technique: str, why: str) -> MitreMapping:
    return MitreMapping(
        tactic_id=tactic[0],
        tactic=tactic[1],
        technique_id=technique_id,
        technique=technique,
        explanation=why,
    )


MAPPINGS: dict[str, tuple[MitreMapping, ...]] = {
    "auth.brute_force": (
        _m(
            _CREDENTIAL_ACCESS,
            "T1110",
            "Brute Force",
            "A high rate of failed authentications from one source is consistent with "
            "systematic guessing of credentials. The events do not show which sub-technique "
            "(guessing, spraying, stuffing) is in use, so the parent technique is used.",
        ),
    ),
    "auth.slow_brute_force": (
        _m(
            _CREDENTIAL_ACCESS,
            "T1110",
            "Brute Force",
            "Persistent failed authentications from one source spread over many hours are "
            "consistent with deliberately slow credential guessing. The events do not show "
            "which sub-technique is in use, so the parent technique is used.",
        ),
    ),
    "auth.password_spray": (
        _m(
            _CREDENTIAL_ACCESS,
            "T1110.003",
            "Password Spraying",
            "One source failing against many distinct accounts with only a few attempts each "
            "is the signature of trying a small set of passwords across many accounts.",
        ),
    ),
    "auth.distributed_brute_force": (
        _m(
            _CREDENTIAL_ACCESS,
            "T1110",
            "Brute Force",
            "Many sources failing against one account is consistent with distributed guessing. "
            "Credential stuffing (T1110.004) would need evidence that the credentials are "
            "reused from elsewhere, which authentication events cannot show, so the parent "
            "technique is used.",
        ),
    ),
    "auth.success_after_failures": (
        _m(
            _CREDENTIAL_ACCESS,
            "T1110",
            "Brute Force",
            "A burst of failures from a source followed by a success may be a guessing "
            "attempt that worked.",
        ),
        _m(
            _INITIAL_ACCESS,
            "T1078",
            "Valid Accounts",
            "If the success was an attacker, the credentials are now being used as a valid "
            "account.",
        ),
    ),
    "auth.multiple_source_ips": (
        _m(
            _INITIAL_ACCESS,
            "T1078",
            "Valid Accounts",
            "One account authenticating from many sources at once can indicate shared or "
            "stolen credentials being used. It can also be benign (VPN, mobile, NAT).",
        ),
    ),
    "auth.unusual_source_ip": (
        _m(
            _INITIAL_ACCESS,
            "T1078",
            "Valid Accounts",
            "A login from a source never seen for an established account can indicate use "
            "of stolen credentials. It can also be benign (new device or network).",
        ),
    ),
    "auth.new_country_login": (
        _m(
            _INITIAL_ACCESS,
            "T1078",
            "Valid Accounts",
            "A login from a country never seen for an established account can indicate use of "
            "stolen credentials. GeoIP is an estimate and VPNs, travel and mobile networks make "
            "it frequently benign.",
        ),
    ),
    "auth.impossible_travel": (
        _m(
            _INITIAL_ACCESS,
            "T1078",
            "Valid Accounts",
            "Consecutive logins too far apart to be one person can indicate that someone else "
            "is using the account. VPNs, proxies and inaccurate GeoIP records produce the same "
            "pattern, so it is a prompt to verify, not evidence.",
        ),
    ),
    "web.suspicious_requests": (
        _m(
            _INITIAL_ACCESS,
            "T1190",
            "Exploit Public-Facing Application",
            "Requests for path-traversal sequences, credential and configuration files or "
            "known exploit paths are what attempts against a public-facing web application "
            "look like. The log shows the attempt, not whether it succeeded.",
        ),
        _m(
            _RECONNAISSANCE,
            "T1595.002",
            "Active Scanning: Vulnerability Scanning",
            "A user agent naming a vulnerability scanner or a probe of well-known vulnerable "
            "paths indicates scanning for weaknesses. The user agent is client-chosen.",
        ),
    ),
    "web.not_found_scan": (
        _m(
            _RECONNAISSANCE,
            "T1595.003",
            "Active Scanning: Wordlist Scanning",
            "Many 404 responses across many distinct paths from one source is how a wordlist "
            "or forced-browsing scan appears in an access log. It can also be a broken "
            "crawler or a misconfigured client.",
        ),
    ),
}

# Rule key -> why no ATT&CK technique is attached.
UNMAPPED: dict[str, str] = {
    "auth.repeated_failed_login": (
        "A handful of failures is usually a mistyped password; on its own it does not "
        "evidence a technique. Sustained volume is covered by auth.brute_force (T1110)."
    ),
    "events.high_volume": (
        "Event volume alone is not adversary behaviour: noisy hosts, scanners and "
        "misconfigured collectors produce the same signal. The events carry no information "
        "that selects a technique."
    ),
    "ml.anomaly": (
        "A statistical outlier is not a technique. The model only says this activity differs "
        "from the baseline it was trained on, and not what the actor is doing; its explanation "
        "lists which measures differ. Mapping it to ATT&CK would be guesswork."
    ),
    "web.server_errors": (
        "A burst of 5xx responses is as often an outage or a faulty deployment as an attack, and "
        "the events do not show intent; mapping it to a technique would be guesswork."
    ),
    "access.repeated_denied": (
        "Repeated denials show something is being refused but not what the actor is trying "
        "to do; mapping to a discovery or access technique would be guesswork."
    ),
}


def mitre_for(rule_key: str) -> tuple[MitreMapping, ...]:
    return MAPPINGS.get(rule_key, ())


def unmapped_reason(rule_key: str) -> str | None:
    return UNMAPPED.get(rule_key)
