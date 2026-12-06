"""Request targets, client addresses and redaction for web logs (nginx).

Everything here is attacker-influenced input: a request path, a query string, a referrer and the
text of an error message are all chosen by whoever sent the request. Every function is pure,
bounded in time and size, and never raises on any input.

Two rules shape the module:

* **Decomposition is structural, never semantic.** A path is split from its query and an
  absolute-form target loses its scheme and authority, but nothing is decoded, dot-collapsed or
  "cleaned up": ``/a/../b`` and ``%2e%2e`` are evidence, and the backend rules read them as sent.
* **Secrets are removed before anything leaves this module's callers.** Query values for
  secret-like parameter names and opaque credential-looking values become ``***``; ``user:pass@``
  is dropped from URLs. Parameter *names* and ordinary values are kept, because they are the
  evidence (``?id=1' OR 1=1``). A secret inside the path itself (a reset token as a path segment)
  cannot be recognised and is not touched; that limitation is documented in ADR-0015.
"""

import re
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address
from urllib.parse import unquote

from soc_collector.parsers.base import clean, normalize_ip
from soc_collector.redact import REDACTED
from soc_collector.regex import ascii_regex

MAX_PATH = 512
MAX_QUERY = 512
MAX_REFERRER = 256
MAX_USER_AGENT = 256
MAX_HOST = 255
MAX_RAW = 8192  # the backend's cap on ``raw``
_MAX_KEY = 128  # parameter names longer than this are never matched against the secret list

# --------------------------------------------------------------------------------------------
# Secret detection
# --------------------------------------------------------------------------------------------

_WORD = (
    r"(?:pass(?:word|wd|phrase|code)?|pwd|token|secret|api[-_]?key|apikey|key|auth(?:orization)?"
    r"|cred(?:ential)?s?|private[-_]?key|session(?:[-_]?id)?|sess|sid|jwt|sig(?:nature)?|otp"
    r"|cookie|csrf|xsrf)"
)
# A secret word delimited by non-alphanumerics (``x-api-key``, ``access_token``, ``?sid=``), or a
# camelCase / run-together suffix (``accessToken``). ``keyword`` and ``monkeys`` do not match.
_SECRET_KEY = ascii_regex(
    rf"(?:^|[^a-z0-9]){_WORD}(?:$|[^a-z0-9])"
    r"|(?:token|secret|password|passwd|apikey|signature|session|sessionid|jwt|auth|key)$"
)
_OPAQUE = ascii_regex(r"[A-Za-z0-9+_=.~-]{32,}")
_JWT = ascii_regex(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
_MIN_DISTINCT = 8  # 'AAAA...' padding (an overflow probe) is evidence, not a credential


def is_secret_key(key: str) -> bool:
    """True when a query parameter name looks like it carries a credential.

    The name is percent-decoded up to twice first, so ``%74oken`` and ``%2574oken`` are caught.
    """
    candidate = key[:_MAX_KEY]
    for _ in range(2):
        decoded = unquote(candidate, errors="replace")
        if decoded == candidate:
            break
        candidate = decoded
    return _SECRET_KEY.search(candidate.lower()) is not None


def is_opaque_value(value: str) -> bool:
    """A long, varied, credential-looking token (hex, base64, JWT) rather than an attack string."""
    if _JWT.fullmatch(value):
        return True
    return _OPAQUE.fullmatch(value) is not None and len(set(value)) >= _MIN_DISTINCT


# --------------------------------------------------------------------------------------------
# Query strings
# --------------------------------------------------------------------------------------------


def _redact_pair(pair: str) -> str:
    key, sep, value = pair.partition("=")
    if sep:
        if is_secret_key(key) or is_opaque_value(value):
            return f"{key}={REDACTED}"
        return pair
    return REDACTED if is_opaque_value(pair) else pair


def redact_query(query: str, limit: int = MAX_QUERY) -> tuple[str, bool]:
    """Redact secret values in a query string and bound it. Returns ``(text, truncated)``."""
    text = clean("&".join(_redact_pair(part) for part in query.split("&")), limit + 1)
    return text[:limit], len(text) > limit


# --------------------------------------------------------------------------------------------
# Free text (raw lines, error messages) and URLs
# --------------------------------------------------------------------------------------------

_URL_USERINFO = ascii_regex(r"(?i)\b([a-z][a-z0-9+.-]{1,15}://)[^\s/@\"'?#]{0,200}@")
_QUERY_PAIR = ascii_regex(r"([?&;])([^=&;\s\"'#]{1,128})=([^&;\s\"'#]{0,2048})")
_BEARER = ascii_regex(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def _redact_query_match(match: re.Match[str]) -> str:
    separator, key, value = match.group(1), match.group(2), match.group(3)
    if is_secret_key(key) or is_opaque_value(value):
        return f"{separator}{key}={REDACTED}"
    return match.group(0)


def redact_text(text: str) -> str:
    """Redact credentials in free text that may contain URLs: error messages and raw lines."""
    out = _URL_USERINFO.sub(lambda m: m.group(1) + REDACTED + "@", text)
    out = _QUERY_PAIR.sub(_redact_query_match, out)
    return _BEARER.sub(lambda m: m.group(1) + " " + REDACTED, out)


def redact_web_raw(line: str) -> str:
    """A web log line made safe to send as ``raw`` (which is off by default).

    Query values and URL credentials are redacted wherever they appear (the request, the
    referrer), then the result is bounded to the backend's cap. Headers other than the user agent
    and referrer are not in the supported formats, so nothing else can carry a credential.
    """
    return redact_text(line.rstrip("\r\n"))[:MAX_RAW]


def redact_referrer(value: str) -> str | None:
    """The referrer as a URL without credentials, query secrets or excess length; ``-`` is None."""
    if value in {"", "-"}:
        return None
    text = _URL_USERINFO.sub(lambda m: m.group(1), value[: MAX_REFERRER * 4])
    base, mark, query = text.partition("?")
    if mark:
        redacted, _ = redact_query(query, MAX_REFERRER)
        text = f"{base}?{redacted}"
    return clean(text, MAX_REFERRER) or None


# --------------------------------------------------------------------------------------------
# Request targets and request lines
# --------------------------------------------------------------------------------------------

_ABSOLUTE = ascii_regex(r"[A-Za-z][A-Za-z0-9+.-]{0,15}://[^/?#]{0,300}")
_METHOD = ascii_regex(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
_PROTOCOL = ascii_regex(r"HTTP/[0-9](?:\.[0-9])?")
_AUTHORITY = ascii_regex(r"[A-Za-z0-9.\[\]:_-]{1,255}")


@dataclass(frozen=True, slots=True)
class Target:
    path: str
    query: str | None
    path_truncated: bool
    query_truncated: bool


def split_target(raw: str) -> Target | None:
    """Split a request-target into path and (redacted) query, or None if it is not one.

    Origin-form (``/a?b``), asterisk-form (``*``) and absolute-form (``http://h/a?b``, whose
    scheme and authority, including any ``user:pass@``, are discarded) are accepted. Anything else
    is not a request target and the caller treats the request as malformed.
    """
    if not raw:
        return None
    rest = raw
    if rest != "*" and not rest.startswith("/"):
        match = _ABSOLUTE.match(rest)
        if match is None:
            return None
        rest = rest[match.end() :]
        if not rest.startswith("/"):  # ``http://host`` or ``http://host?q``: the path is "/"
            rest = "/" + rest if rest.startswith("?") else "/"
    path, mark, query = rest.partition("?")
    cleaned = clean(path, MAX_PATH + 1)
    path, path_truncated = cleaned[:MAX_PATH], len(cleaned) > MAX_PATH
    if not path:
        return None
    if not mark:
        return Target(path, None, path_truncated, False)
    redacted, query_truncated = redact_query(query)
    return Target(path, redacted or None, path_truncated, query_truncated)


@dataclass(frozen=True, slots=True)
class RequestInfo:
    """A parsed request line. ``malformed`` means nothing from it is trusted or copied."""

    method: str | None = None
    path: str | None = None
    query: str | None = None
    http_version: str | None = None
    malformed: bool = False
    path_truncated: bool = False
    query_truncated: bool = False
    # The method exactly as logged, kept only when normalizing its case changed it (``get``): the
    # normalized ``method`` is what rules and filters see, this keeps the evidence.
    method_as_logged: str | None = None


MALFORMED_REQUEST = RequestInfo(malformed=True)


def parse_request_line(value: str) -> RequestInfo:
    """``GET /a?b HTTP/1.1`` (nginx ``$request``) into its parts.

    A request nginx could not parse (garbage bytes, an empty request logged as ``-``, a bad method
    or target) is ``malformed`` and carries no method, path or query: nothing is copied out of
    garbage. HTTP/0.9 (``GET /a``) has no version. ``CONNECT`` takes an authority, not a path.
    """
    if value in {"", "-"}:
        return MALFORMED_REQUEST
    method, space, rest = value.partition(" ")
    if not space or _METHOD.fullmatch(method) is None:
        return MALFORMED_REQUEST
    rest = rest.lstrip(" ")  # nginx accepts several spaces after the method (observed: 200)
    target, space2, protocol = rest.rpartition(" ")
    version: str | None = None
    if space2 and _PROTOCOL.fullmatch(protocol):
        version = protocol[5:]
    else:
        target = rest
    if not target or " " in target:
        return MALFORMED_REQUEST
    if method.upper() == "CONNECT":
        if _AUTHORITY.fullmatch(target) is None:
            return MALFORMED_REQUEST
        return RequestInfo(
            method=method.upper(),
            path=target,
            http_version=version,
            method_as_logged=method if method != method.upper() else None,
        )
    split = split_target(target)
    if split is None:
        return MALFORMED_REQUEST
    return RequestInfo(
        method=method.upper(),
        path=split.path,
        query=split.query,
        http_version=version,
        path_truncated=split.path_truncated,
        query_truncated=split.query_truncated,
        method_as_logged=method if method != method.upper() else None,
    )


# --------------------------------------------------------------------------------------------
# Client addresses
# --------------------------------------------------------------------------------------------


def client_ip(text: str) -> tuple[str, bool] | None:
    """Canonical client address and whether it was an IPv4-mapped IPv6 address, else None.

    ``::ffff:192.0.2.9`` (what a dual-stack nginx logs for an IPv4 client) is reported as
    ``192.0.2.9`` so that one client is one entity across applications; the flag records that the
    mapping was removed. It is the same address, not an invented one. Anything that is not an IP
    literal (a hostname, ``unix:``) is None.
    """
    canonical = normalize_ip(text.strip("[]"))
    if canonical is None:
        return None
    address = ip_address(canonical)
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped), True
    return canonical, False


def safe_text(value: str, limit: int) -> str | None:
    """A bounded, printable header-like value; ``-`` and empty are None."""
    if value in {"", "-"}:
        return None
    return clean(value, limit) or None


def redact_message(text: str, limit: int) -> tuple[str, bool]:
    """An error-log message made safe: credentials redacted, non-printables replaced, bounded."""
    redacted = clean(redact_text(text), limit + 1)
    return redacted[:limit], len(redacted) > limit


__all__ = [
    "MALFORMED_REQUEST",
    "MAX_HOST",
    "MAX_PATH",
    "MAX_QUERY",
    "MAX_RAW",
    "MAX_REFERRER",
    "MAX_USER_AGENT",
    "RequestInfo",
    "Target",
    "client_ip",
    "is_opaque_value",
    "is_secret_key",
    "parse_request_line",
    "redact_message",
    "redact_query",
    "redact_referrer",
    "redact_text",
    "redact_web_raw",
    "safe_text",
    "split_target",
]
