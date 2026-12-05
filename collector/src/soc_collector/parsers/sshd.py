"""sshd messages (OpenSSH 8-9.x, ``sshd`` and the 9.8+ ``sshd-session`` process).

Every pattern is anchored at both ends and bounded. Attacker-controlled text (the username in
failed and invalid-user lines) sits in a greedy group that is followed by a fixed tail, so the
**rightmost** ``from <ip> port <n>`` is the one sshd wrote; a username crafted to look like log
syntax cannot move the source IP. Real forged lines are in ``tests/fixtures/auth_iso.log``.
"""

from soc_collector.parsers.base import (
    MAX_USERNAME,
    Body,
    BodyResult,
    Failed,
    FailureReason,
    Ignored,
    RecordKind,
    clean,
    normalize_ip,
    normalize_port,
)
from soc_collector.regex import ascii_regex

_METHOD = r"[a-z][a-z0-9/-]{0,31}"
_USER = r".{0,2048}"
_FROM = r" from (?P<ip>\S{1,255}) port (?P<port>\d{1,5})"
_FINGERPRINT = r"(?:: [A-Za-z0-9-]{1,32} (?:SHA256|MD5):\S{1,128})?"

_ACCEPTED = ascii_regex(
    rf"Accepted (?P<method>{_METHOD}) for (?P<user>.{{1,2048}}){_FROM} ssh2(?:: .{{0,512}})?"
)
_FAILED = ascii_regex(
    rf"Failed (?P<method>{_METHOD}) for (?:(?P<invalid>invalid user) )?(?P<user>{_USER})"
    rf"{_FROM} ssh2{_FINGERPRINT}"
)
_INVALID = ascii_regex(rf"Invalid user (?P<user>{_USER}){_FROM}(?: ssh2)?")
_MAX_AUTH = ascii_regex(
    rf"(?:error: )?maximum authentication attempts exceeded for (?:(?P<invalid>invalid user) )?"
    rf"(?P<user>{_USER}){_FROM} ssh2 \[preauth\]"
)
# "Connection closed by authenticating user alice 10.0.0.1 port 22 [preauth]": no "from" here.
_CLOSE_USER = ascii_regex(
    r"(?:Connection closed|Disconnected from|Connection reset) by "
    r"(?P<kind>authenticating|invalid) user (?P<user>.{1,2048}) "
    r"(?P<ip>\S{1,255}) port (?P<port>\d{1,5}) \[preauth\]"
)
_CLOSE_BARE = ascii_regex(
    r"(?:Connection closed|Disconnected from|Connection reset) by "
    r"(?P<ip>\S{1,255}) port (?P<port>\d{1,5}) \[preauth\]"
)


def _imitates_log_syntax(user: str) -> bool:
    """A username holding log-structure words is a forgery attempt (or a very odd account)."""
    return " from " in user or " port " in user or " ssh2" in user


def _body(
    kind: RecordKind,
    user: str | None,
    ip_text: str,
    port_text: str,
    *,
    method: str | None = None,
    invalid: bool = False,
) -> Body | Failed:
    ip = normalize_ip(ip_text)
    if ip is None:
        return Failed(FailureReason.NON_IP_SOURCE)
    port = normalize_port(port_text)
    if port is None:
        return Failed(FailureReason.MALFORMED_MESSAGE)
    username = clean(user, MAX_USERNAME) if user else None
    return Body(
        kind=kind,
        username=username or None,
        remote_ip=ip,
        port=port,
        auth_method=method,
        invalid_user=invalid,
        suspicious_syntax=_imitates_log_syntax(user) if user else False,
    )


def parse_sshd(message: str) -> BodyResult:
    if message.startswith("Accepted "):
        m = _ACCEPTED.fullmatch(message)
        if m is None:
            return Failed(FailureReason.MALFORMED_MESSAGE)
        return _body(RecordKind.SSH_ACCEPTED, m["user"], m["ip"], m["port"], method=m["method"])
    if message.startswith("Failed "):
        m = _FAILED.fullmatch(message)
        if m is None:
            return Failed(FailureReason.MALFORMED_MESSAGE)
        return _body(
            RecordKind.SSH_FAILED,
            m["user"],
            m["ip"],
            m["port"],
            method=m["method"],
            invalid=m["invalid"] is not None,
        )
    if message.startswith("Invalid user "):
        m = _INVALID.fullmatch(message)
        if m is None:
            return Failed(FailureReason.MALFORMED_MESSAGE)
        return _body(RecordKind.SSH_INVALID_USER, m["user"], m["ip"], m["port"], invalid=True)
    if "maximum authentication attempts exceeded" in message[:64]:
        m = _MAX_AUTH.fullmatch(message)
        if m is None:
            return Failed(FailureReason.MALFORMED_MESSAGE)
        return _body(
            RecordKind.SSH_MAX_AUTH, m["user"], m["ip"], m["port"], invalid=m["invalid"] is not None
        )
    if message.endswith("[preauth]"):
        m = _CLOSE_USER.fullmatch(message)
        if m is not None:
            return _body(
                RecordKind.SSH_PREAUTH_CLOSE,
                m["user"],
                m["ip"],
                m["port"],
                invalid=m["kind"] == "invalid",
            )
        m = _CLOSE_BARE.fullmatch(message)
        if m is not None:
            return _body(RecordKind.SSH_PREAUTH_CLOSE, None, m["ip"], m["port"])
    return Ignored()
