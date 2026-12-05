"""sudo and su messages.

Command arguments are not extracted by default: only the executable is kept. With
``sudo_log_args`` the arguments are kept after redaction. The working directory is never kept.

Known ambiguity: sudo does not escape the working directory or the command, so a directory
named ``x ; USER=root ; COMMAND=y`` can imitate structure. Fields before the command are read
leftmost; such lines are flagged ``suspicious_syntax`` rather than trusted.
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
)
from soc_collector.redact import redact_command
from soc_collector.regex import ascii_regex

_SUFFIX = (
    r"(?:TTY=(?P<tty>[^\s;]{1,64}) ; )?PWD=(?P<pwd>.{0,1024}?) ; "
    r"USER=(?P<target>[^\s;]{1,64}) ; (?:TSID=[^\s;]{1,32} ; )?COMMAND=(?P<cmd>.{0,4096})"
)
_WHO = r"(?P<user>[^\s:]{1,64}) : "
_COMMAND = ascii_regex(_WHO + _SUFFIX)
_FAILURE = ascii_regex(
    _WHO + r"(?:(?P<attempts>\d{1,3}) incorrect password attempts?|(?P<sudoers>user NOT in sudoers)"
    r"|(?P<denied>command not allowed)|(?P<needpw>a password is required)) ; " + _SUFFIX
)
_FAILURE_WORDS = (
    "incorrect password",
    "NOT in sudoers",
    "command not allowed",
    "password is required",
)

_SU_OK = ascii_regex(r"\(to (?P<target>[^\s)]{1,64})\) (?P<user>\S{1,64}) on (?P<tty>\S{1,64})")
_SU_FAIL = ascii_regex(
    r"FAILED SU \(to (?P<target>[^\s)]{1,64})\) (?P<user>\S{1,64}) on (?P<tty>\S{1,64})"
)
_SU_OLD_OK = ascii_regex(r"Successful su for (?P<target>\S{1,64}) by (?P<user>\S{1,64})")
_SU_OLD_FAIL = ascii_regex(r"FAILED su for (?P<target>\S{1,64}) by (?P<user>\S{1,64})")


def _command_text(raw: str, *, log_args: bool) -> str:
    text = clean(raw, 1024)
    if log_args:
        return redact_command(text)
    return text.split(None, 1)[0][: MAX_USERNAME * 4] if text else ""


def parse_sudo(message: str, *, log_args: bool) -> BodyResult:
    text = message.lstrip()
    failure = any(word in text[:80] for word in _FAILURE_WORDS)
    match = (_FAILURE if failure else _COMMAND).fullmatch(text)
    if match is None:
        return (
            Failed(FailureReason.MALFORMED_MESSAGE) if failure or " COMMAND=" in text else Ignored()
        )
    cmd = match["cmd"]
    suspicious = " ; COMMAND=" in match["pwd"] or " ; USER=" in match["pwd"] or " ; USER=" in cmd
    reason: str | None = None
    attempts: int | None = None
    kind = RecordKind.SUDO_COMMAND
    if failure:
        kind = RecordKind.SUDO_FAILURE
        if match["attempts"]:
            reason, attempts = "incorrect_password", int(match["attempts"])
        elif match["sudoers"]:
            reason = "not_in_sudoers"
        elif match["denied"]:
            reason = "command_not_allowed"
        else:
            reason = "password_required"
    return Body(
        kind=kind,
        username=clean(match["user"], MAX_USERNAME) or None,
        target_user=clean(match["target"], MAX_USERNAME) or None,
        tty=clean(match["tty"], 64) if match["tty"] else None,
        command=_command_text(cmd, log_args=log_args) or None,
        failure_reason=reason,
        attempts=attempts,
        suspicious_syntax=suspicious,
    )


def parse_su(message: str) -> BodyResult:
    for pattern, kind in (
        (_SU_FAIL, RecordKind.SU_FAILURE),
        (_SU_OLD_FAIL, RecordKind.SU_FAILURE),
        (_SU_OK, RecordKind.SU_SUCCESS),
        (_SU_OLD_OK, RecordKind.SU_SUCCESS),
    ):
        match = pattern.fullmatch(message)
        if match is not None:
            tty = match.groupdict().get("tty")
            return Body(
                kind=kind,
                username=clean(match["user"], MAX_USERNAME) or None,
                target_user=clean(match["target"], MAX_USERNAME) or None,
                tty=clean(tty, 64) if tty else None,
            )
    if message.startswith(("FAILED SU", "FAILED su", "Successful su")):
        return Failed(FailureReason.MALFORMED_MESSAGE)
    return Ignored()
