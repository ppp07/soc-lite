"""Reading and summarising the status file for ``soc-collector status``.

The status file is data written by another process, so it is treated as untrusted: it is opened
without following symlinks, size-capped, parsed strictly, and **only whitelisted fields are
printed**, each validated against a fixed vocabulary or a strict pattern. Free text from the
file is never echoed; the operator instructions shown come from this code, not from the file.
Reading takes no lock and writes nothing, so it is safe beside a running collector.
"""

import errno
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Any

from soc_collector.pipeline import OPERATOR_ACTIONS, PipelineState
from soc_collector.sender import FailureKind
from soc_collector.status import STATUS_NAME
from soc_collector.tailer import NoticeKind

STALE_AFTER_SECONDS = 60.0  # the running loop refreshes the file at least every ~5 s
MAX_STATUS_BYTES = 1 << 20
_VERSION = re.compile(r"[0-9A-Za-z.+-]{1,32}", re.ASCII)
_COUNTERS = ("events_sent", "events_duplicate", "events_rejected", "batches_accepted")
_GAUGES = ("pending_events", "sources_with_problems")


class Lifecycle(StrEnum):
    STARTING = "starting"
    RUNNING = "running"
    STOPPING = "stopping"
    STOPPED = "stopped"  # a requested shutdown completed
    HALTED = "halted"  # delivery halted permanently (exit code 5)
    FAILED = "failed"  # an unexpected failure (exit code 70)


_LIVE = frozenset({Lifecycle.STARTING, Lifecycle.RUNNING, Lifecycle.STOPPING})


class StatusExit(IntEnum):
    OK = 0
    DEGRADED = 1
    UNAVAILABLE = 3  # no usable status file
    HALTED = 5
    UNCLEAN = 6  # the process is gone (or silent) without having stopped cleanly


class StatusUnavailable(Exception):
    """The status file cannot be used. Carries a reason code only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _reject_constant(_: str) -> None:
    raise ValueError


def load_status(state_dir: Path) -> dict[str, Any]:
    """Read ``delivery_status.json``. Raises StatusUnavailable with a reason code."""
    path = state_dir / STATUS_NAME
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        raise StatusUnavailable("missing") from None
    except OSError as exc:
        raise StatusUnavailable("symlink" if exc.errno == errno.ELOOP else "unreadable") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise StatusUnavailable("not_regular")
        if info.st_size > MAX_STATUS_BYTES:
            raise StatusUnavailable("too_large")
        data = os.read(fd, MAX_STATUS_BYTES + 1)
    except OSError:
        raise StatusUnavailable("unreadable") from None
    finally:
        os.close(fd)
    try:
        document = json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise StatusUnavailable("malformed") from None
    if not isinstance(document, dict):
        raise StatusUnavailable("malformed")
    return document


@dataclass(frozen=True, slots=True)
class StatusSummary:
    exit_code: StatusExit
    headline: str
    lines: tuple[str, ...]


def pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # it exists, it just belongs to someone else
    except OSError:
        return False
    return True


def _enum_value[E: StrEnum](enum: type[E], value: object) -> E | None:
    return enum(value) if isinstance(value, str) and value in {m.value for m in enum} else None


def _table(document: dict[str, Any], key: str) -> dict[str, Any]:
    value = document.get(key)
    return value if isinstance(value, dict) else {}


def _time(value: object) -> datetime | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    return moment if moment.tzinfo is not None else None


def _small_int(value: object, high: int = 2**40) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < high:
        return None
    return value


def summarize(
    document: dict[str, Any],
    *,
    now: datetime | None = None,
    alive: Any = pid_alive,
) -> StatusSummary:
    """Turn a (hostile-until-validated) status document into a verdict and safe text."""
    now = now or datetime.now(UTC)
    process = _table(document, "process")
    lifecycle = _enum_value(Lifecycle, process.get("lifecycle"))
    state = _enum_value(PipelineState, document.get("state"))
    updated = _time(document.get("updated_at"))
    if lifecycle is None or state is None or updated is None:
        raise StatusUnavailable("malformed")
    pid = _small_int(process.get("pid"), 2**32)
    halt = _enum_value(FailureKind, document.get("halt_reason"))
    age = max((now - updated).total_seconds(), 0.0)
    counters = _table(document, "counters")
    gauges = _table(document, "gauges")
    problem_kinds: list[str] = []
    entries = document.get("source_problems")
    for entry in entries if isinstance(entries, list) else []:
        kinds = entry.get("problems") if isinstance(entry, dict) else None
        for kind in kinds if isinstance(kinds, list) else []:
            found = _enum_value(NoticeKind, kind)
            if found is not None and found.value not in problem_kinds:
                problem_kinds.append(found.value)
    problem_count = len(entries) if isinstance(entries, list) else 0

    live = lifecycle in _LIVE
    gone = live and (pid is None or not alive(pid) or age > STALE_AFTER_SECONDS)
    if gone:
        code, headline = (
            StatusExit.UNCLEAN,
            "UNCLEAN: the collector is not running and did not stop cleanly",
        )
    elif lifecycle is Lifecycle.FAILED:
        code, headline = (
            StatusExit.UNCLEAN,
            "FAILED: the collector stopped after an unexpected error",
        )
    elif lifecycle is Lifecycle.HALTED or state is PipelineState.HALTED:
        code, headline = StatusExit.HALTED, "HALTED: delivery is halted and needs an operator"
    elif lifecycle is Lifecycle.STOPPED:
        code, headline = StatusExit.OK, "STOPPED: the collector was shut down cleanly"
    elif state is not PipelineState.RUNNING or problem_count:
        code, headline = (
            StatusExit.DEGRADED,
            "DEGRADED: running, but delivery or a source has a problem",
        )
    else:
        code, headline = StatusExit.OK, "OK: running"

    version = process.get("version")
    started = _time(process.get("started_at"))
    lines = [
        f"  lifecycle:      {lifecycle.value}"
        + (f" (pid {pid})" if pid is not None else "")
        + f", status updated {int(age)}s ago",
        f"  delivery state: {state.value}",
    ]
    if started is not None:
        lines.append(f"  started:        {started.astimezone(UTC).isoformat(timespec='seconds')}")
    if isinstance(version, str) and _VERSION.fullmatch(version):
        lines.append(f"  version:        {version}")
    if halt is not None:
        lines.append(f"  halt reason:    {halt.value}")
        action = OPERATOR_ACTIONS.get(halt)
        if action:
            lines.append(f"  what to do:     {action}")
    if problem_count:
        shown = ", ".join(problem_kinds) or "unknown"
        lines.append(f"  source problems: {problem_count} source(s): {shown}")
    values = [f"{n}={v}" for n in _COUNTERS if (v := _small_int(counters.get(n))) is not None]
    values += [f"{n}={v}" for n in _GAUGES if (v := _small_int(gauges.get(n))) is not None]
    if values:
        lines.append("  this process:   " + " ".join(values) + " (counters reset on restart)")
    return StatusSummary(code, headline, tuple(lines))
