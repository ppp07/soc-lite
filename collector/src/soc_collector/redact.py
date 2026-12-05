"""Best-effort redaction of secrets in command lines, applied before anything leaves the host.

This is a safety net, not a guarantee: command lines are free-form. The defaults send only the
executable path; arguments are opt-in (``sudo_log_args``) and always pass through here.
"""

from soc_collector.regex import ascii_regex

REDACTED = "***"
MAX_ARGS_CHARS = 512

_WORDS = (
    r"(?:pass(?:word|wd|phrase)?|pwd|token|secret|api[-_]?key|auth(?:orization)?"
    r"|credentials?|private[-_]?key|client[-_]?secret)"
)
# --password=x, --password x, -token=x
_FLAG_VALUE = ascii_regex(
    rf"(?i)(--?[a-z0-9_-]{{0,24}}{_WORDS}[a-z0-9_-]{{0,12}}(?:=|\s+))(?!-)(\S+)"
)
# KEY=value environment assignments whose name looks secret
_ENV_ASSIGN = ascii_regex(rf"(?i)\b([A-Z0-9_]{{0,32}}{_WORDS}[A-Z0-9_]{{0,32}}=)(\S+)")
# mysql-style -pSECRET (attached value)
_SHORT_P = ascii_regex(r"(?<!\S)-p(?=\S)(?!\d{1,5}(?:\s|$))\S+")
# scheme://user:password@host
_URL_CREDS = ascii_regex(r"(?i)\b([a-z][a-z0-9+.-]{1,16}://)[^\s/@:]*:[^\s/@]*@")
_BEARER = ascii_regex(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
# long opaque strings (hex/base64/JWT-like) are probably keys
_OPAQUE = ascii_regex(r"\b[A-Za-z0-9+_-]{32,}={0,2}")


def redact_command(text: str, limit: int = MAX_ARGS_CHARS) -> str:
    out = _FLAG_VALUE.sub(lambda m: m.group(1) + REDACTED, text)
    out = _ENV_ASSIGN.sub(lambda m: m.group(1) + REDACTED, out)
    out = _URL_CREDS.sub(lambda m: m.group(1) + REDACTED + "@", out)
    out = _BEARER.sub(lambda m: m.group(1) + " " + REDACTED, out)
    out = _SHORT_P.sub("-p" + REDACTED, out)
    out = _OPAQUE.sub(REDACTED, out)
    return out[:limit]


MAX_RAW = 8192  # the backend's cap on ``raw``
_SUDO_TAIL = ascii_regex(r"(.*?\bCOMMAND=)(.*)")
_SUDO_PWD = ascii_regex(r"\bPWD=.*? ; USER=")


def redact_raw_line(line: str, *, sudo_command: bool, keep_args: bool) -> str:
    """Redact an original log line before it may be sent as ``raw`` (off by default).

    For sudo lines the working directory is always masked, and the command's arguments are
    removed unless ``keep_args`` (then they are redacted). The cut happens at the *first*
    ``COMMAND=``; text an attacker plants earlier only makes more of the line count as command,
    which errs on the side of removing more. Every line then passes the generic redaction.
    """
    text = line.rstrip("\r\n")
    if sudo_command:
        match = _SUDO_TAIL.fullmatch(text)
        if match is not None:
            head, command = match.group(1), match.group(2)
            head = _SUDO_PWD.sub("PWD=*** ; USER=", head, count=1)
            if keep_args:
                command = redact_command(command, limit=MAX_RAW)
            else:
                command = command.split(None, 1)[0] if command.strip() else ""
            text = head + command
    return redact_command(text, limit=MAX_RAW)
