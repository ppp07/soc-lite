"""One log line in, one :data:`ParseResult` out. Never raises on input.

Order of work is cheap-first: size, syslog header, program dispatch, message parse, and only for
lines that produce an event the timestamp (so the many irrelevant lines in an auth log never
cost a failure count or a timezone calculation).
"""

from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, tzinfo

from soc_collector.parsers.base import (
    MAX_LINE_CHARS,
    AuthRecord,
    Body,
    BodyResult,
    Failed,
    FailureReason,
    Ignored,
    Parsed,
    ParseResult,
    clean,
)
from soc_collector.parsers.pam import parse_pam
from soc_collector.parsers.sshd import parse_sshd
from soc_collector.parsers.sudo import parse_su, parse_sudo
from soc_collector.parsers.timestamps import TimestampError, parse_iso, parse_legacy
from soc_collector.regex import ascii_regex

_HEADER = ascii_regex(
    r"(?P<host>\S{1,255}) (?P<prog>[A-Za-z0-9_./-]{1,64})(?:\[(?P<pid>\d{1,10})\])?: ?(?P<msg>.*)"
)
_SSHD = frozenset({"sshd", "sshd-session"})
_LEGACY_STAMP_LEN = 15  # "Dec  3 19:39:34"


@dataclass(frozen=True, slots=True)
class ParserOptions:
    sudo_log_args: bool = False  # off by default: only the executable of a sudo command is kept


def _now() -> datetime:
    return datetime.now(UTC)


class LineParser:
    """Parses lines of one source. ``tz`` interprets legacy (zone-less) timestamps."""

    def __init__(
        self,
        tz: tzinfo,
        options: ParserOptions | None = None,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self._tz = tz
        self._options = options or ParserOptions()
        self._clock = clock

    def parse(self, line: str, *, reference: datetime | None = None) -> ParseResult:
        """``reference`` anchors year inference for legacy timestamps (default: now). Pass the
        file's modification time when reading content that already existed."""
        if reference is not None and reference.tzinfo is None:
            msg = "reference must be timezone-aware"
            raise ValueError(msg)
        try:
            return self._parse(line, reference)
        except Exception:  # isolation: no input may stop the collector
            return Failed(FailureReason.INTERNAL_ERROR)

    def _parse(self, line: str, reference: datetime | None) -> ParseResult:
        if len(line) > MAX_LINE_CHARS:
            return Failed(FailureReason.LINE_TOO_LONG)
        line = line.rstrip("\r\n")
        if not line.strip():
            return Ignored()
        if line[0].isdigit():
            stamp, _, rest = line.partition(" ")
            iso = True
        elif len(line) > _LEGACY_STAMP_LEN and line[_LEGACY_STAMP_LEN] == " ":
            stamp, rest, iso = line[:_LEGACY_STAMP_LEN], line[_LEGACY_STAMP_LEN + 1 :], False
        else:
            return Failed(FailureReason.NOT_SYSLOG)
        header = _HEADER.fullmatch(rest)
        if header is None:
            return Failed(FailureReason.NOT_SYSLOG)
        program, message = header["prog"], header["msg"]
        body = self._dispatch(program, message)
        if not isinstance(body, Body):
            return body  # Suppressed, Ignored or Failed
        now = self._clock()
        try:
            if iso:
                instant, ambiguous = parse_iso(stamp, now)
            else:
                instant, ambiguous = parse_legacy(stamp, self._tz, reference or now, now)
        except TimestampError as exc:
            return Failed(exc.reason)
        return Parsed(
            AuthRecord(
                **asdict(body),
                timestamp=instant,
                hostname=clean(header["host"]),
                program=program,
                pid=int(header["pid"]) if header["pid"] else None,
                timestamp_ambiguous=ambiguous,
            )
        )

    def _dispatch(self, program: str, message: str) -> BodyResult:
        if message.startswith("pam_"):
            return parse_pam(message)
        if program in _SSHD:
            return parse_sshd(message)
        if program == "sudo":
            return parse_sudo(message, log_args=self._options.sudo_log_args)
        if program == "su":
            return parse_su(message)
        return Ignored()
