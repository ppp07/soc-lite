"""The operational runner: startup, the polling loop, shutdown and exit codes.

Lifecycle (ADR-0014, Stage 6)
-----------------------------
*Startup* (fail fast, messages never contain secrets or log content): open the state directory
and take the single-instance lock (``flock``), log what the store did, check the sources, build
the pipeline, write the first status. *Runtime* is ``Pipeline.run``: one thread, one poll at a
time, so polls never overlap and checkpoints are never committed concurrently. *Shutdown*: a
signal only sets an event; the loop stops before the next source poll or batch, an in-flight
HTTP request is allowed to finish (bounded by ``server.timeout_seconds``) and, if confirmed, its
checkpoint is committed. Unconfirmed events are abandoned in memory and **never committed**;
the next start rereads them with identical fingerprints and the backend de-duplicates. A second
signal exits at once, which is equally safe for the same reason. Cleanup order: close the
tailers, write the final status, release the lock.

The lock is an ``flock`` on a local file: the kernel releases it however the process dies, so a
stale lock cannot exist. ``state_dir`` must therefore be on a local filesystem (``flock`` is
unreliable on NFS).
"""

import logging
import os
import signal
import sys
import threading
import time
import traceback
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import IntEnum
from pathlib import Path
from types import FrameType
from typing import Any

from soc_collector import __version__
from soc_collector.config import Config, SourceConfig
from soc_collector.errors import LockHeldError, StateError
from soc_collector.fsutil import SourceError, SourceProblem, open_regular
from soc_collector.health import Lifecycle, StatusUnavailable, load_status
from soc_collector.mapping import EventMapper, MapperSettings, required_source_apps
from soc_collector.metrics import Metrics
from soc_collector.parsers import (
    COMBINED,
    LineParser,
    ParserOptions,
    WebAccessParser,
    WebErrorParser,
)
from soc_collector.parsers.protocol import LineParserProtocol
from soc_collector.pipeline import Pipeline, PipelineState, Source
from soc_collector.sender import EventSender, Transport
from soc_collector.state import CheckpointStore, _prepare_directory
from soc_collector.status import StatusWriter
from soc_collector.tailer import LogTailer

_logger = logging.getLogger("soc_collector.runner")

STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class ExitCode(IntEnum):
    OK = 0  # clean shutdown after SIGINT, SIGTERM or SIGHUP
    CONFIG = 2  # invalid configuration, credentials or usage
    STARTUP = 3  # unsafe/unusable state directory, newer checkpoint, no usable source
    LOCKED = 4  # another instance holds the lock
    HALTED = 5  # permanent delivery halt: a supervisor must NOT restart automatically
    RUNTIME = 70  # unexpected failure (cleanup still ran)
    # A second signal forces an exit with 128 + signal number (130 SIGINT, 143 SIGTERM, 129 SIGHUP).


class ForcedExit(BaseException):
    """Raised by the second stop signal. Safe: a checkpoint only moves after a confirmation."""

    def __init__(self, code: int) -> None:
        super().__init__(code)
        self.code = code


# --- logging -------------------------------------------------------------------------------------


class _SafeFormatter(logging.Formatter):
    """Never prints an exception's message (it can quote log content or paths): only its type
    and the code locations of the traceback."""

    def formatException(self, ei: Any) -> str:
        kind, _value, tb = ei
        frames = traceback.extract_tb(tb)[-8:]
        where = "; ".join(f"{Path(f.filename).name}:{f.lineno} in {f.name}" for f in frames)
        return f"{getattr(kind, '__name__', 'Exception')} (message omitted) at {where}"


_handler: logging.Handler | None = None


def configure_logging(level: str = "info") -> None:
    """Log to stderr in one fixed format. Idempotent."""
    global _handler
    logger = logging.getLogger("soc_collector")
    if _handler is not None:
        logger.removeHandler(_handler)
    _handler = logging.StreamHandler(sys.stderr)
    _handler.setFormatter(_SafeFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logger.addHandler(_handler)
    logger.setLevel(level.upper())


def _log_unexpected(exc: BaseException) -> None:
    frames = traceback.extract_tb(exc.__traceback__)[-8:]
    where = "; ".join(f"{Path(f.filename).name}:{f.lineno} in {f.name}" for f in frames)
    _logger.error("unexpected failure: %s (message omitted) at %s", type(exc).__name__, where)


# --- signals -------------------------------------------------------------------------------------


def install_signal_handlers(stop: threading.Event) -> Callable[[], None]:
    """SIGINT, SIGTERM and SIGHUP request a graceful stop; a second one forces the exit.

    Must be called from the main thread. Returns a function that restores the previous handlers.
    """
    if threading.current_thread() is not threading.main_thread():
        msg = "signal handlers can only be installed from the main thread"
        raise RuntimeError(msg)

    def handler(signum: int, _frame: FrameType | None) -> None:
        name = signal.Signals(signum).name
        if not stop.is_set():
            stop.set()
            _logger.info("shutdown requested (%s)", name)
            return
        for other in STOP_SIGNALS:
            signal.signal(other, signal.SIG_IGN)
        _logger.warning("second %s: exiting now; unconfirmed events are resent on restart", name)
        raise ForcedExit(128 + signum)

    previous = {s: signal.signal(s, handler) for s in STOP_SIGNALS}

    def restore() -> None:
        for sig, old in previous.items():
            signal.signal(sig, old)

    return restore


# --- source and state preflight ------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SourceCheck:
    path: str
    problem: SourceProblem | None  # None: usable


@dataclass(frozen=True, slots=True)
class PreflightReport:
    checks: tuple[SourceCheck, ...]

    @property
    def fatal(self) -> bool:
        """No usable source, and at least one that exists but cannot be used. (All sources
        missing is fine: they may appear after rotation and are monitored.)"""
        usable = any(c.problem is None for c in self.checks)
        broken = any(c.problem not in (None, SourceProblem.MISSING) for c in self.checks)
        return not usable and broken


def preflight_sources(sources: Sequence[SourceConfig]) -> PreflightReport:
    checks: list[SourceCheck] = []
    for source in sources:
        path = str(source.path)
        try:
            fd, _ = open_regular(path)
        except SourceError as error:
            checks.append(SourceCheck(path, error.problem))
        else:
            os.close(fd)
            checks.append(SourceCheck(path, None))
    return PreflightReport(tuple(checks))


def check_state_dir(state_dir: Path) -> str | None:
    """Read-only: why the state directory could not be used, or None. Never creates or locks."""
    try:
        os.lstat(state_dir)
    except FileNotFoundError:
        parent = state_dir.parent
        return None if parent.is_dir() else f"parent directory {parent} does not exist"
    except OSError as exc:
        return f"cannot inspect {state_dir}: {exc.strerror}"
    try:
        _prepare_directory(state_dir, [])  # it exists, so this only validates
    except StateError as exc:
        return str(exc)
    return None


# --- construction --------------------------------------------------------------------------------


def _parser_for(source: SourceConfig, config: Config) -> LineParserProtocol:
    """The parser for a source kind; ``auth`` stays the default (Day 12 configs unchanged)."""
    match source.kind:
        case "nginx_access":
            return WebAccessParser(source.log_format or COMBINED)
        case "nginx_error":
            return WebErrorParser(source.tz)
        case _:
            return LineParser(source.tz, ParserOptions(sudo_log_args=config.options.sudo_log_args))


@dataclass(frozen=True, slots=True)
class Built:
    pipeline: Pipeline
    tailers: tuple[LogTailer, ...]
    metrics: Metrics


def build_pipeline(
    config: Config,
    store: CheckpointStore,
    *,
    stop: threading.Event,
    transport: Transport | None = None,
    clock: Callable[[], float] = time.monotonic,
    metrics: Metrics | None = None,
) -> Built:
    """Wire every configured setting into the components (one place, tested for completeness)."""
    metrics = metrics or Metrics()
    tailers: list[LogTailer] = []
    sources: list[Source] = []
    for source in config.sources:
        tailer = LogTailer(source.path, store, from_start=config.options.from_start)
        tailers.append(tailer)
        sources.append(Source(tailer, _parser_for(source, config), str(source.path)))
    pipeline = Pipeline(
        sources,
        EventMapper(MapperSettings.from_config(config, store.host_id)),
        EventSender(
            config.server,
            transport=transport,
            max_retry_after=config.retry.max_retry_after_seconds,
        ),
        metrics,
        config.retry,
        batch_size=config.options.batch_size,
        status=StatusWriter(Path(config.state_dir)),
        source_apps=required_source_apps(config),
        should_stop=stop.is_set,
        clock=clock,
    )
    return Built(pipeline, tuple(tailers), metrics)


# --- the run -------------------------------------------------------------------------------------


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _log_previous_run(state_dir: Path) -> None:
    try:
        previous = load_status(state_dir)
        process = previous.get("process")
        lifecycle = Lifecycle(process["lifecycle"]) if isinstance(process, dict) else None
    except (StatusUnavailable, KeyError, ValueError, TypeError):
        return
    if lifecycle is None:
        return
    if lifecycle in (Lifecycle.STARTING, Lifecycle.RUNNING, Lifecycle.STOPPING):
        _logger.warning("the previous run did not stop cleanly (last status: %s)", lifecycle.value)
    else:
        _logger.info("the previous run ended: %s", lifecycle.value)


def run_collector(
    config: Config,
    *,
    stop: threading.Event,
    transport: Transport | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    """Run until ``stop`` is set or delivery halts. Returns the process exit code."""
    state_dir = Path(config.state_dir)
    try:
        store = CheckpointStore.open(state_dir, [s.path for s in config.sources])
    except LockHeldError:
        _logger.error("another collector instance is already running (state directory is locked)")
        return int(ExitCode.LOCKED)
    except StateError as exc:
        _logger.error("startup failed: %s", exc)
        return int(ExitCode.STARTUP)

    tailers: tuple[LogTailer, ...] = ()
    pipeline: Pipeline | None = None
    code: int = ExitCode.RUNTIME
    lifecycle, reason = Lifecycle.FAILED, "unexpected_error"
    try:
        for note in store.notes:
            _logger.warning("state: %s", note.value)
        if os.geteuid() == 0:
            _logger.warning(
                "running as root: use a dedicated service user that can read the logs "
                "(for example a member of the adm group)"
            )
        report = preflight_sources(config.sources)
        for check in report.checks:
            if check.problem is not None:
                _logger.warning("source %s: %s", check.path, check.problem.value)
        if report.fatal:
            _logger.error(
                "startup failed: no usable log source (at least one exists but is unusable)"
            )
            code, reason = ExitCode.STARTUP, "no_usable_source"
            return code
        _log_previous_run(state_dir)
        built = build_pipeline(config, store, stop=stop, transport=transport, clock=clock)
        pipeline, tailers = built.pipeline, built.tailers
        pipeline.set_process(
            pid=os.getpid(),
            started_at=_now_iso(),
            version=__version__,
            lifecycle=Lifecycle.STARTING.value,
            exit_reason=None,
            exit_code=None,
        )
        pipeline.publish(force=True)
        pipeline.set_process(lifecycle=Lifecycle.RUNNING.value)
        pipeline.publish(force=True)
        _logger.info("collector started (%d source(s))", len(config.sources))
        _logger.info(
            "events are sent with source_app: %s; if the SOC-Lite source restricts allowed_apps it "
            "must list all of them, or the server rejects the events and delivery halts",
            ", ".join(required_source_apps(config)),
        )
        final = pipeline.run(stop, idle_seconds=config.options.flush_interval_seconds)
        if final is PipelineState.HALTED:
            code, lifecycle, reason = ExitCode.HALTED, Lifecycle.HALTED, "halted"
        else:
            code, lifecycle, reason = ExitCode.OK, Lifecycle.STOPPED, "requested"
    except ForcedExit as forced:
        code, lifecycle, reason = forced.code, Lifecycle.STOPPED, "forced"
    except Exception as exc:
        _log_unexpected(exc)
        code, lifecycle, reason = ExitCode.RUNTIME, Lifecycle.FAILED, "unexpected_error"
    finally:
        _shutdown(pipeline, tailers, store, lifecycle, reason, code)
    return code


def _shutdown(
    pipeline: Pipeline | None,
    tailers: Sequence[LogTailer],
    store: CheckpointStore,
    lifecycle: Lifecycle,
    reason: str,
    code: int,
) -> None:
    """Release everything, in order. Nothing here commits a checkpoint."""
    if pipeline is not None and pipeline.pending_events:
        _logger.warning(
            "stopping with %d unconfirmed event(s); the checkpoint is unchanged and they will "
            "be resent after restart",
            pipeline.pending_events,
        )
    for tailer in tailers:
        try:
            tailer.close()
        except Exception as exc:  # cleanup must continue
            _log_unexpected(exc)
    if pipeline is not None:
        try:
            pipeline.set_process(lifecycle=lifecycle.value, exit_reason=reason, exit_code=code)
            pipeline.publish(force=True)
        except Exception as exc:
            _log_unexpected(exc)
    store.close()
    _logger.info("collector stopped (%s)", reason)
