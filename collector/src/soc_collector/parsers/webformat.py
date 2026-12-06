"""nginx ``log_format`` templates, compiled once and scanned in linear time (ADR-0015, decision 3).

A template is the string from ``log_format`` (``'$remote_addr - $remote_user [$time_local] ...'``)
split into literal text and whitelisted ``$variables``. It is **not** turned into one big regular
expression: a regex with a free-text field in it can be steered by an attacker, and it can
backtrack. The scanner below uses only ``str.find``, ``str.rfind`` and ``str.startswith``, so its
cost is bounded by the line length times the (capped) number of template elements.

Why a crafted ``$remote_user`` matters, and how it is contained. nginx's default escaping turns
``"``, ``\\`` and control bytes into ``\\xNN``, but it does **not** escape spaces or brackets, and
the HTTP Basic user name is chosen by the client. A user name such as
``x [05/Dec/2026:00:00:00 +0000] "GET /admin HTTP/1.1" 200 5 "-" "-" y`` makes the line contain a
second, forged timestamp and request. Because quotes are escaped, every *quoted* field is safe to
delimit, so the scanner:

* parses everything **before** the one free-text variable left to right (the client address is a
  token with no spaces), and everything **after** it right to left, anchored on the quoted fields
  and the real timestamp's closing bracket, which a forged one inside the user name cannot reach;
* hands whatever is left in the middle to ``$remote_user``, which is then only ever data.

The rules that make this sound are enforced when the template is compiled, so a template that
could be mis-parsed is a **configuration error at startup**, never a silent mis-parse:

* only whitelisted variables (no ``$http_cookie``, ``$http_authorization`` or other header:
  credentials never enter the pipeline). The one exception is ``$http_x_forwarded_for``, which is
  accepted so that Rocky Linux's stock ``main`` format works, and is **ignored**: it is matched for
  position, never returned to a parser, never used for the client address, and blanked in ``raw``;
* fields that can contain spaces (``$request``, ``$time_local``, ``$http_referer``,
  ``$http_user_agent``, ``$upstream_response_time``) must sit inside ``"..."`` or ``[...]``;
* two variables must be separated by literal text; no variable may appear twice;
* ``$remote_addr``, a time, ``$status`` and a request (``$request`` or method plus URI) are
  required.

Logs written with ``escape=none`` (quotes not escaped) cannot be delimited safely and are not
supported; ``escape=json`` is JSON-format territory and is also out of scope.
"""

from dataclasses import dataclass
from enum import Enum

from soc_collector.parsers.web_base import MAX_WEB_LINE_CHARS
from soc_collector.regex import ascii_regex

MAX_TEMPLATE_CHARS = 1024
MAX_ELEMENTS = 64


class FormatError(ValueError):
    """A ``log_format`` template that is unsupported or unsafe. Carries only template text."""


class Kind(Enum):
    TOKEN = "token"  # noqa: S105 - no whitespace; delimited by the literal that follows it
    ENCLOSED = "enclosed"  # may contain spaces; must be inside "..." or [...]
    FREE = "free"  # attacker-controlled free text; resolved by right-to-left anchoring


@dataclass(frozen=True, slots=True)
class VarSpec:
    kind: Kind
    max_len: int


_URI_MAX = 8192
VARIABLES: dict[str, VarSpec] = {
    "remote_addr": VarSpec(Kind.TOKEN, 64),
    "remote_user": VarSpec(Kind.FREE, 2048),
    "time_local": VarSpec(Kind.ENCLOSED, 40),
    "time_iso8601": VarSpec(Kind.TOKEN, 40),
    "request": VarSpec(Kind.ENCLOSED, MAX_WEB_LINE_CHARS),
    "request_method": VarSpec(Kind.TOKEN, 32),
    "request_uri": VarSpec(Kind.TOKEN, _URI_MAX),
    "server_protocol": VarSpec(Kind.TOKEN, 16),
    "status": VarSpec(Kind.TOKEN, 3),
    "body_bytes_sent": VarSpec(Kind.TOKEN, 19),
    "bytes_sent": VarSpec(Kind.TOKEN, 19),
    "request_length": VarSpec(Kind.TOKEN, 19),
    "http_referer": VarSpec(Kind.ENCLOSED, _URI_MAX),
    "http_user_agent": VarSpec(Kind.ENCLOSED, _URI_MAX),
    "request_time": VarSpec(Kind.TOKEN, 16),
    "upstream_response_time": VarSpec(Kind.ENCLOSED, 256),
    "host": VarSpec(Kind.TOKEN, 255),
    # Accepted ONLY so that a distribution's stock format (Rocky's ``main``) can be used. The value
    # is client-supplied and is never stored: see IGNORED.
    "http_x_forwarded_for": VarSpec(Kind.ENCLOSED, _URI_MAX),
}
# Variables that are matched for position and then discarded: they are not in the ``values`` that
# ``extract`` returns (so no parser can read them), and the line sent as ``raw`` has them blanked.
IGNORED = frozenset({"http_x_forwarded_for"})
IGNORED_MARK = "[ignored]"
_CLOSERS = {'"': '"', "[": "]"}
_NAME = ascii_regex(r"[A-Za-z0-9_]+")


@dataclass(frozen=True, slots=True)
class Var:
    name: str
    closer: str | None = None  # the enclosing delimiter's closing character, for ENCLOSED


type Element = str | Var


def _tokenize(template: str) -> list[str | Var]:
    out: list[str | Var] = []
    buffer: list[str] = []
    i = 0
    while i < len(template):
        char = template[i]
        if char != "$":
            buffer.append(char)
            i += 1
            continue
        if template.startswith("{", i + 1):
            end = template.find("}", i + 2)
            if end == -1:
                msg = "unterminated ${...} in log_format"
                raise FormatError(msg)
            name, i = template[i + 2 : end], end + 1
        else:
            match = _NAME.match(template, i + 1)
            if match is None:
                msg = "a lone '$' in log_format is not a variable"
                raise FormatError(msg)
            name, i = match.group(), match.end()
        if buffer:
            out.append("".join(buffer))
            buffer = []
        out.append(Var(name))
    if buffer:
        out.append("".join(buffer))
    return out


def _unsupported(name: str) -> FormatError:
    if name.startswith(("http_", "cookie_", "sent_http_", "arg_")) or "authorization" in name:
        msg = (
            f"${name} is not supported: header and argument variables other than $http_referer "
            "and $http_user_agent can carry credentials and are never read"
        )
    else:
        msg = f"${name} is not a supported log_format variable"
    return FormatError(msg)


def _with_closers(elements: list[str | Var]) -> list[str | Var]:
    out: list[str | Var] = []
    for index, element in enumerate(elements):
        if not isinstance(element, Var):
            out.append(element)
            continue
        spec = VARIABLES[element.name]
        before = elements[index - 1] if index > 0 else None
        after = elements[index + 1] if index + 1 < len(elements) else None
        opener = before[-1] if isinstance(before, str) and before else None
        closer = _CLOSERS.get(opener) if opener else None
        enclosed = closer is not None and isinstance(after, str) and after.startswith(closer)
        if spec.kind is Kind.ENCLOSED and not enclosed:
            msg = (
                f"${element.name} can contain spaces and must be written inside "
                '"..." or [...] in log_format'
            )
            raise FormatError(msg)
        out.append(Var(element.name, closer if enclosed else None))
    return out


@dataclass(frozen=True, slots=True)
class LogFormat:
    template: str
    elements: tuple[str | Var, ...]
    free_index: int | None

    def extract(self, line: str) -> dict[str, str] | None:
        """The raw text of every variable in ``line``, or None if it does not match."""
        found = self.extract_with_spans(line)
        return None if found is None else found[0]

    def extract_with_spans(self, line: str) -> tuple[dict[str, str], list[tuple[int, int]]] | None:
        """``(values, ignored spans)``, or None if the line does not match.

        Linear time. Never raises. Values are checked only for shape and length here; the access
        parser validates each one (address, time, status, ...). A variable in :data:`IGNORED` is
        checked for shape like any other but its text is not in ``values``; only where it sits in
        the line is returned, so that the caller can blank it.
        """
        values: dict[str, str] = {}
        spans: list[tuple[int, int]] = []
        stop = len(self.elements) if self.free_index is None else self.free_index
        pos = self._scan_left(line, stop, values, spans)
        if pos < 0:
            return None
        if self.free_index is None:
            return (values, spans) if pos == len(line) else None
        right = self._scan_right(line, pos, values, spans)
        if right < pos:
            return None
        free = self.elements[self.free_index]
        assert isinstance(free, Var)  # noqa: S101 - narrowing for mypy
        value = line[pos:right]
        if len(value) > VARIABLES[free.name].max_len:
            return None
        values[free.name] = value
        return values, spans

    def _scan_left(
        self, line: str, stop: int, values: dict[str, str], spans: list[tuple[int, int]]
    ) -> int:
        pos = 0
        for index in range(stop):
            element = self.elements[index]
            if isinstance(element, str):
                if not line.startswith(element, pos):
                    return -1
                pos += len(element)
                continue
            following = self.elements[index + 1] if index + 1 < len(self.elements) else None
            if isinstance(following, str):
                end = line.find(following, pos)
                if end < 0:
                    return -1
            else:
                end = len(line)
            if not _valid(element, line[pos:end]):
                return -1
            if element.name in IGNORED:
                spans.append((pos, end))
            else:
                values[element.name] = line[pos:end]
            pos = end
        return pos

    def _scan_right(
        self, line: str, low: int, values: dict[str, str], spans: list[tuple[int, int]]
    ) -> int:
        assert self.free_index is not None  # noqa: S101 - narrowing for mypy
        high = len(line)
        index = len(self.elements) - 1
        while index > self.free_index:
            element = self.elements[index]
            if isinstance(element, str):
                if not line.endswith(element, low, high):
                    return -1
                high -= len(element)
                index -= 1
                continue
            before = self.elements[index - 1]
            assert isinstance(before, str)  # noqa: S101 - variables are never adjacent
            begin = line.rfind(before, low, high)
            if begin < 0:
                return -1
            start = begin + len(before)
            if not _valid(element, line[start:high]):
                return -1
            if element.name in IGNORED:
                spans.append((start, high))
            else:
                values[element.name] = line[start:high]
            high = start
            index -= 1
        return high


def scrub_spans(line: str, spans: list[tuple[int, int]]) -> str:
    """``line`` with each span replaced by :data:`IGNORED_MARK`."""
    out: list[str] = []
    last = 0
    for start, end in sorted(spans):
        out.append(line[last:start])
        out.append(IGNORED_MARK)
        last = end
    out.append(line[last:])
    return "".join(out)


def _valid(element: Var, value: str) -> bool:
    spec = VARIABLES[element.name]
    if len(value) > spec.max_len:
        return False
    if spec.kind is Kind.TOKEN:
        # A token is never empty. An enclosed field may be: a real nginx logs ``""`` for a
        # request it never received a line for (a client that sent only a blank line).
        return bool(value) and " " not in value and "\t" not in value
    if element.closer is not None:  # ENCLOSED: a bare closer means unescaped quotes (escape=none)
        return element.closer not in value
    return True


def compile_format(template: str) -> LogFormat:
    """Compile a ``log_format`` template, or raise :class:`FormatError` saying why not."""
    if not template or len(template) > MAX_TEMPLATE_CHARS:
        msg = f"log_format must be 1-{MAX_TEMPLATE_CHARS} characters"
        raise FormatError(msg)
    tokens = _tokenize(template)
    if len(tokens) > MAX_ELEMENTS:
        msg = "log_format has too many elements"
        raise FormatError(msg)
    seen: set[str] = set()
    for index, token in enumerate(tokens):
        if not isinstance(token, Var):
            continue
        if token.name not in VARIABLES:
            raise _unsupported(token.name)
        if token.name in seen:
            msg = f"${token.name} appears twice in log_format"
            raise FormatError(msg)
        seen.add(token.name)
        if index + 1 < len(tokens) and isinstance(tokens[index + 1], Var):
            msg = "two log_format variables must be separated by literal text"
            raise FormatError(msg)
    missing = [
        label
        for label, present in (
            ("$remote_addr", "remote_addr" in seen),
            ("$time_local or $time_iso8601", bool(seen & {"time_local", "time_iso8601"})),
            ("$status", "status" in seen),
            (
                "$request (or $request_method and $request_uri)",
                "request" in seen or {"request_method", "request_uri"} <= seen,
            ),
        )
        if not present
    ]
    if missing:
        msg = "log_format is missing required variable(s): " + ", ".join(missing)
        raise FormatError(msg)
    elements = _with_closers(tokens)
    free = [i for i, e in enumerate(elements) if isinstance(e, Var) and e.name == "remote_user"]
    return LogFormat(template, tuple(elements), free[0] if free else None)


COMBINED_TEMPLATE = (
    '$remote_addr - $remote_user [$time_local] "$request" '
    '$status $body_bytes_sent "$http_referer" "$http_user_agent"'
)
COMMON_TEMPLATE = '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent'
COMBINED = compile_format(COMBINED_TEMPLATE)
COMMON = compile_format(COMMON_TEMPLATE)


def resolve_format(value: str) -> LogFormat:
    """``combined``, ``common`` or a template. A bare word that is neither is an error."""
    if value == "combined":
        return COMBINED
    if value == "common":
        return COMMON
    if "$" not in value:
        msg = f"unknown log_format name {value!r}: use 'combined', 'common' or a template"
        raise FormatError(msg)
    return compile_format(value)
