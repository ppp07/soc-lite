"""PAM ``pam_unix`` authentication failures.

For sshd, sudo and su the same attempt is also logged by the program itself ("Failed password",
the sudo failure summary, "FAILED SU"), so the PAM line is *suppressed* there; counting both would
double the failures that thresholds are tuned on. Only services with no such companion line
(console login, ftp, cron, ...) produce a PAM record. Session open/close lines and PAM chatter
("check pass; user unknown") are ignored.
"""

from soc_collector.parsers.base import (
    MAX_USERNAME,
    Body,
    BodyResult,
    Failed,
    FailureReason,
    Ignored,
    RecordKind,
    Suppressed,
    SuppressReason,
    clean,
    normalize_ip,
)
from soc_collector.regex import ascii_regex

_PAM = ascii_regex(r"pam_unix\((?P<svc>[A-Za-z0-9_.-]{1,64}):(?P<type>[a-z]{1,16})\): (?P<rest>.*)")
_AUTH_FAILURE = ascii_regex(
    r"authentication failure; logname=(?P<logname>\S{0,64}) uid=(?P<uid>\d{1,10}) "
    r"euid=(?P<euid>\d{1,10}) tty=(?P<tty>\S{0,64}) ruser=(?P<ruser>\S{0,64}) "
    r"rhost=(?P<rhost>\S{0,255})(?: +user=(?P<user>.{0,2048}))? *"
)
_SSHD = frozenset({"sshd"})
_SUDO = frozenset({"sudo", "sudo-i"})
_SU = frozenset({"su", "su-l"})


def parse_pam(message: str) -> BodyResult:
    head = _PAM.fullmatch(message)
    if head is None or head["type"] != "auth":
        return Ignored()
    rest = head["rest"]
    if not rest.startswith("authentication failure"):
        return Ignored()  # "check pass; user unknown", "auth could not identify password", ...
    service = head["svc"]
    if service in _SSHD:
        return Suppressed(SuppressReason.PAM_SSHD_DUPLICATE)
    if service in _SUDO:
        return Suppressed(SuppressReason.PAM_SUDO_DUPLICATE)
    if service in _SU:
        return Suppressed(SuppressReason.PAM_SU_DUPLICATE)
    fields = _AUTH_FAILURE.fullmatch(rest)
    if fields is None:
        return Failed(FailureReason.MALFORMED_MESSAGE)
    remote_ip: str | None = None
    if fields["rhost"]:
        remote_ip = normalize_ip(fields["rhost"])
        if remote_ip is None:
            return Failed(FailureReason.NON_IP_SOURCE)
    user = fields["user"] or fields["ruser"]
    return Body(
        kind=RecordKind.PAM_AUTH_FAILURE,
        username=clean(user, MAX_USERNAME) or None if user else None,
        remote_ip=remote_ip,
        tty=clean(fields["tty"], 64) or None,
        pam_service=service,
    )
