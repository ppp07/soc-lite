"""Tailer -> parser -> mapper -> sender -> commit, with the delivery rules in one place.

The rules (ADR-0014, "Stage 5"):

1. **A checkpoint advances only after the server confirmed the events.** ``tailer.commit`` is
   called exclusively from ``_acknowledged``, after ``EventSender.attempt`` returned ``ACK``.
2. **Uncertain means not delivered.** Timeouts, dropped connections, bad responses: the same
   events are sent again with the same fingerprints (the backend de-duplicates).
3. **Nothing is skipped to unblock the queue.** A poll's events stay in memory, and the sources
   are not polled again, until they are confirmed (backpressure: at most one poll's worth of
   lines, ``max_lines``, is ever held for delivery, and the tailer caps what it reads ahead).
4. **Permanent errors halt.** A halted pipeline stops reading and sending, writes its reason to
   the status file and the log, and leaves every checkpoint exactly where it was, so a restart
   after the cause is fixed resends everything that was never confirmed.

Transient failures (network, timeout, 429, 5xx, partial storage failure) back off with jitter and
keep retrying at the capped delay indefinitely: they end when the server returns, and nothing is
lost meanwhile. After ``max_attempts`` consecutive failures the state is ``stalled`` (loudly
logged, same retries). Uncertain failures (malformed answers, TLS errors) halt after
``max_attempts``: retrying forever against something that is not our server helps nobody.
"""

import logging
import random
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from soc_collector.config import SERVER_MAX_BATCH, RetryConfig
from soc_collector.errors import StateError
from soc_collector.mapping import Dropped, EventMapper, Mapped
from soc_collector.metrics import Counter, Gauge, Metrics
from soc_collector.parsers import Failed, Ignored, Parsed, Suppressed, WebParsed
from soc_collector.parsers.protocol import LineParserProtocol
from soc_collector.retry import backoff_delay
from soc_collector.sender import AttemptResult, Disposition, EventSender, FailureKind, HttpClass
from soc_collector.status import StatusWriter
from soc_collector.tailer import LogTailer, NoticeKind, Position

_logger = logging.getLogger("soc_collector.pipeline")
HEARTBEAT_SECONDS = 5.0  # the loop wakes at least this often, so the status file stays fresh

_WARN_NOTICES = frozenset(
    {
        NoticeKind.ROTATION_GAP,
        NoticeKind.OVERSIZED_LINE,
        NoticeKind.SOURCE_MISSING,
        NoticeKind.SOURCE_UNREADABLE,
        NoticeKind.SOURCE_SYMLINK_REJECTED,
        NoticeKind.SOURCE_NOT_REGULAR,
        NoticeKind.SOURCE_IO_ERROR,
        NoticeKind.STARTED_AT_END,
    }
)

OPERATOR_ACTIONS: dict[FailureKind, str] = {
    FailureKind.AUTH_REJECTED: (
        "The server refused the API key (401/403). Check the key, its ingest:write scope and "
        "that the source is active in SOC-Lite, then restart. No events were lost: nothing was "
        "acknowledged."
    ),
    FailureKind.EVENTS_REJECTED: (
        "The server rejected events as invalid. Look at 'rejected_fields' (for source_app, "
        "register the source's allowed_apps; otherwise check the collector and server versions), "
        "fix the cause and restart. Events the server already stored are acknowledged as "
        "duplicates when resent. Nothing was skipped."
    ),
    FailureKind.CLIENT_ERROR: (
        "The server refused the request (4xx). Check server.url (path, proxy) and the server "
        "version, then restart. Nothing was acknowledged."
    ),
    FailureKind.REDIRECT: (
        "The server answered with a redirect, which is never followed (it would forward the API "
        "key). Set server.url to the final address and restart."
    ),
    FailureKind.PAYLOAD_TOO_LARGE: (
        "A single event exceeds the server's request size limit. Raise "
        "SOC_INGEST_MAX_BODY_BYTES on the server or disable options.include_raw, then restart."
    ),
    FailureKind.MALFORMED_RESPONSE: (
        "The server's answers were not valid ingest responses (a proxy or the wrong URL?). "
        "Check server.url and anything between the collector and SOC-Lite, then restart."
    ),
    FailureKind.UNEXPECTED_STATUS: (
        "The server returned an unexpected status. Check server.url and any proxy, then restart."
    ),
    FailureKind.TLS: (
        "TLS verification failed repeatedly. Check the certificate and the host's trust store; "
        "verification is never disabled. Restart after fixing it."
    ),
    FailureKind.MAPPER_ERROR: (
        "An unexpected internal error occurred while mapping one log line. That line was NOT "
        "committed or skipped, and everything before it was delivered. Keep the log file and the "
        "state directory, report the bug without sending log content publicly, and restart after "
        "upgrading: delivery resumes at that line."
    ),
    FailureKind.COMMIT_PROTOCOL: (
        "Internal error: a checkpoint position was refused. This is a bug; report it. Restart "
        "resends from the last checkpoint."
    ),
}


def operator_action(halt: "_Halt", source_apps: Sequence[str]) -> str:
    """What an operator should do about a halt. A rejected ``source_app`` gets a specific answer:
    the server's ``allowed_apps`` for this source does not list what this collector sends."""
    if halt.kind is FailureKind.EVENTS_REJECTED and "source_app" in halt.rejected_fields:
        apps = ", ".join(source_apps) or "the collector's source_app values"
        return (
            "The server refused events because their source_app is not permitted for this "
            f"API key's source. This collector sends: {apps}. Add every one to the source's "
            "allowed_apps in SOC-Lite (the collector never changes server permissions), then "
            "restart. Nothing was lost: no checkpoint moved, and the events are resent."
        )
    return OPERATOR_ACTIONS.get(halt.kind, "")


class PipelineState(StrEnum):
    RUNNING = "running"
    BACKING_OFF = "backing_off"  # a recent attempt failed transiently; waiting to retry
    STALLED = "stalled"  # max_attempts consecutive failures; still retrying at the maximum delay
    HALTED = "halted"  # a permanent condition: nothing more is read or sent until restart


@dataclass(slots=True)
class _Work:
    """One poll's events, awaiting confirmation. Prefix ``k`` confirmed => commit ``ends[k-1]``."""

    tailer: LogTailer
    events: list[dict[str, Any]]
    ends: list[Position]  # ends[i]: the checkpoint that is safe once events[0..i] are confirmed
    cursor: int = 0  # events before this index are confirmed
    limit: int = SERVER_MAX_BATCH
    pending_commit: Position | None = None  # confirmed by the server, checkpoint not yet written
    halt_after: "_Halt | None" = None  # halt once the events above are confirmed and committed


@dataclass(frozen=True, slots=True)
class Source:
    tailer: LogTailer
    parser: LineParserProtocol
    name: str = ""  # for the status file only (an administrator-configured path)


@dataclass(frozen=True, slots=True)
class StepReport:
    state: PipelineState
    busy: bool  # work happened: call step() again without waiting
    wait_seconds: float  # otherwise, how long it is useful to wait


@dataclass(slots=True)
class _Failures:
    attempts: int = 0  # consecutive failed attempts for the current batch
    last: FailureKind | None = None


@dataclass(slots=True)
class _Halt:
    kind: FailureKind
    rejected_fields: tuple[str, ...] = ()
    rejected: int = 0


@dataclass(slots=True)
class _Schedule:
    next_attempt: float = 0.0
    failures: _Failures = field(default_factory=_Failures)
    commit_failures: int = 0


class Pipeline:
    def __init__(
        self,
        sources: Sequence[Source],
        mapper: EventMapper,
        sender: EventSender,
        metrics: Metrics,
        retry: RetryConfig,
        *,
        batch_size: int = 100,
        status: StatusWriter | None = None,
        source_apps: Sequence[str] = (),
        should_stop: Callable[[], bool] = lambda: False,
        clock: Callable[[], float] = time.monotonic,
        rng: Callable[[], float] = random.random,  # not security relevant: jitter only
    ) -> None:
        if not 1 <= batch_size <= SERVER_MAX_BATCH:
            msg = f"batch_size must be 1 to {SERVER_MAX_BATCH}"
            raise ValueError(msg)
        self._sources = list(sources)
        self._mapper = mapper
        self._sender = sender
        self._metrics = metrics
        self._retry = retry
        self._batch_size = batch_size
        self._status = status
        self._source_apps = tuple(source_apps)
        self._clock = clock
        self._rng = rng
        self._work: _Work | None = None
        self._state = PipelineState.RUNNING
        self._halt: _Halt | None = None
        self._sched = _Schedule()
        self._should_stop = should_stop
        self._problems: dict[int, frozenset[NoticeKind]] = {}
        self._process: dict[str, Any] = {}

    # --- introspection -----------------------------------------------------------------------

    @property
    def state(self) -> PipelineState:
        return self._state

    @property
    def halt_reason(self) -> FailureKind | None:
        return self._halt.kind if self._halt else None

    @property
    def pending_events(self) -> int:
        work = self._work
        return len(work.events) - work.cursor if work else 0

    # --- driving -----------------------------------------------------------------------------

    def step(self) -> StepReport:
        """One unit of work. Never raises for server, network or log-file problems."""
        busy = False
        if self._state is not PipelineState.HALTED:
            if self._work is not None:
                if self._clock() >= self._sched.next_attempt:
                    busy = self._resume(self._work)
            else:
                busy = self._poll_all()
        wait = 0.0
        if self._work is not None and self._state is not PipelineState.HALTED:
            wait = max(self._sched.next_attempt - self._clock(), 0.0)
        self.publish()
        return StepReport(self._state, busy, wait)

    def run(self, stop: threading.Event, *, idle_seconds: float) -> PipelineState:
        """Drive ``step`` until ``stop`` is set or delivery halts. Returns the final state."""
        self._should_stop = stop.is_set  # stop checks between sources and between batches
        while not stop.is_set() and self._state is not PipelineState.HALTED:
            report = self.step()
            if not report.busy:
                wait = report.wait_seconds if report.wait_seconds > 0 else idle_seconds
                stop.wait(min(wait, HEARTBEAT_SECONDS))
        self.publish(force=True)
        return self._state

    def set_process(self, **fields: Any) -> None:
        """Process metadata for the status file (pid, lifecycle, ...). Codes and numbers only."""
        self._process.update(fields)

    # --- reading and mapping -----------------------------------------------------------------

    def _poll_all(self) -> bool:
        busy = False
        for source in self._sources:
            if self._work is not None or self._state is PipelineState.HALTED:
                break  # backpressure: unconfirmed events block further reading
            if self._should_stop():
                break
            busy = self._poll_one(source) or busy
        return busy

    def _poll_one(self, source: Source) -> bool:
        result = source.tailer.poll()
        for notice in result.notices:
            self._metrics.inc(Counter.SOURCE_NOTICES, notice.kind)
            if notice.kind is NoticeKind.ROTATION_GAP:
                self._metrics.inc(Counter.ROTATION_GAPS)
            if notice.kind in _WARN_NOTICES:
                _logger.warning("source notice: %s", notice.kind.value)
        self._track_problems(source)
        lines = result.lines
        if not lines:
            return False
        self._metrics.inc(Counter.LINES_READ, amount=len(lines))
        events: list[dict[str, Any]] = []
        ends: list[Position] = []
        poison_at: int | None = None
        for index, line in enumerate(lines):
            parsed = source.parser.parse(line.text, reference=line.reference)
            if isinstance(parsed, Parsed | WebParsed):
                self._metrics.inc(Counter.RECORDS_PARSED, parsed.record.kind)
                try:
                    scrubbed = parsed.line if isinstance(parsed, WebParsed) else None
                    text = scrubbed or line.text
                    mapped = self._mapper.map(parsed.record, line=text, origin=line.origin)
                except Exception as exc:
                    # Never skip it: the lines before are delivered and committed, this one and
                    # everything after stay uncommitted, and delivery halts. Only the exception
                    # *type* is logged: its message may quote log content.
                    _logger.error(
                        "mapper raised %s; the line was not committed or skipped",
                        type(exc).__name__,
                    )
                    poison_at = index
                    break
                if isinstance(mapped, Mapped):
                    if events:  # everything before this line is safe once the previous event is
                        ends[-1] = lines[index - 1].end
                    events.append(mapped.event)
                    ends.append(line.end)  # provisional; the next event or the last line fixes it
                elif isinstance(mapped, Dropped):
                    self._metrics.inc(Counter.EVENTS_DROPPED, mapped.reason)
            elif isinstance(parsed, Suppressed):
                self._metrics.inc(Counter.LINES_SUPPRESSED, parsed.reason)
            elif isinstance(parsed, Failed):
                self._metrics.inc(Counter.PARSE_FAILURES, parsed.reason)
            elif isinstance(parsed, Ignored):
                self._metrics.inc(Counter.LINES_IGNORED)
        halt: _Halt | None = None
        handled = lines
        if poison_at is not None:
            self._metrics.inc(Counter.DELIVERY_FAILURES, FailureKind.MAPPER_ERROR)
            halt = _Halt(FailureKind.MAPPER_ERROR)
            handled = lines[:poison_at]
            if not handled:
                self._enter_halt(halt)  # the very first line: nothing to deliver or commit
                return True
        last_end = handled[-1].end
        if not events:
            # Nothing to deliver: the lines were handled (ignored, suppressed, or counted as
            # failures/drops). Commit them straight away.
            work = _Work(source.tailer, [], [], pending_commit=last_end, halt_after=halt)
            self._work = work
            self._resume(work)
            return True
        ends[-1] = last_end
        self._metrics.inc(Counter.EVENTS_QUEUED, amount=len(events))
        work = _Work(source.tailer, events, ends, limit=self._batch_size, halt_after=halt)
        self._work = work
        self._resume(work)
        return True

    def _track_problems(self, source: Source) -> None:
        now = source.tailer.active_problems
        before = self._problems.get(id(source), frozenset())
        if before and not now:
            self._metrics.inc(Counter.SOURCE_RECOVERIES)
            _logger.info("source recovered: %s", source.name or "unnamed")
        self._problems[id(source)] = now

    # --- delivery ----------------------------------------------------------------------------

    def _resume(self, work: _Work) -> bool:
        """Finish a commit that failed earlier, then deliver what remains. True if it advanced."""
        advanced = False
        if work.pending_commit is not None:
            if not self._commit(work):
                return advanced
            advanced = True
        while (
            work.cursor < len(work.events)
            and self._state is not PipelineState.HALTED
            and not self._should_stop()  # between batches: the unsent rest stays uncommitted
        ):
            if not self._send_next(work):
                return advanced
            advanced = True
        if work.cursor >= len(work.events) and work.pending_commit is None:
            self._work = None
            self._sched = _Schedule()
            if work.halt_after is not None:
                self._enter_halt(work.halt_after)
            elif self._state is not PipelineState.HALTED:
                self._state = PipelineState.RUNNING
        return advanced

    def _send_next(self, work: _Work) -> bool:
        """Attempt the next batch. True only if the server confirmed it and the commit stuck."""
        size = min(work.limit, len(work.events) - work.cursor)
        chunk = work.events[work.cursor : work.cursor + size]
        if self._sched.failures.attempts:
            self._metrics.inc(Counter.RETRY_ATTEMPTS)
        result = self._sender.attempt(chunk)
        if not (result.disposition is Disposition.SPLIT and result.http is HttpClass.NONE):
            # (a local split decision means nothing was sent)
            self._metrics.inc(Counter.BATCHES_ATTEMPTED)
            self._metrics.inc(Counter.HTTP_RESPONSES, result.http)
        match result.disposition:
            case Disposition.ACK:
                return self._acknowledged(work, size, result)
            case Disposition.SPLIT:
                if size == 1:
                    self._enter_halt(_Halt(FailureKind.PAYLOAD_TOO_LARGE))
                    return False
                work.limit = max(1, size // 2)
                self._metrics.inc(Counter.BATCH_SPLITS)
                return True  # try again immediately with the smaller batch
            case Disposition.PERMANENT:
                self._metrics.inc(Counter.DELIVERY_FAILURES, result.kind)
                self._metrics.inc(Counter.EVENTS_REJECTED, amount=result.rejected)
                self._enter_halt(
                    _Halt(
                        result.kind or FailureKind.CLIENT_ERROR,
                        result.rejected_fields,
                        result.rejected,
                    )
                )
                return False
            case _:  # RETRY, UNCERTAIN
                self._failed_attempt(result)
                return False

    def _acknowledged(self, work: _Work, size: int, result: AttemptResult) -> bool:
        self._metrics.inc(Counter.BATCHES_ACCEPTED)
        self._metrics.inc(Counter.EVENTS_SENT, amount=result.accepted)
        self._metrics.inc(Counter.EVENTS_DUPLICATE, amount=result.duplicates)
        self._sched.failures = _Failures()
        if self._state is not PipelineState.HALTED:
            self._state = PipelineState.RUNNING
        work.cursor += size
        work.pending_commit = work.ends[work.cursor - 1]
        return self._commit(work)

    def _commit(self, work: _Work) -> bool:
        """The only call to ``tailer.commit``. The server has confirmed everything up to it."""
        position = work.pending_commit
        if position is None:
            return True
        try:
            work.tailer.commit(position)
        except StateError:
            # The server has the events but the checkpoint did not move. Safe: the commit is
            # idempotent and is retried; a crash now only means a harmless re-send.
            self._metrics.inc(Counter.CHECKPOINT_COMMIT_ERRORS)
            self._sched.commit_failures += 1
            delay = backoff_delay(self._sched.commit_failures, self._retry, self._rng)
            self._schedule(delay, self._sched.commit_failures)
            _logger.error(
                "checkpoint could not be written (%d consecutive); will retry",
                self._sched.commit_failures,
            )
            return False
        except ValueError:
            self._enter_halt(_Halt(FailureKind.COMMIT_PROTOCOL))
            return False
        self._metrics.inc(Counter.CHECKPOINT_COMMITS)
        work.pending_commit = None
        self._sched.commit_failures = 0
        return True

    # --- failure handling --------------------------------------------------------------------

    def _failed_attempt(self, result: AttemptResult) -> None:
        kind = result.kind or FailureKind.NETWORK
        failures = self._sched.failures
        failures.attempts += 1
        failures.last = kind
        self._metrics.inc(Counter.DELIVERY_FAILURES, kind)
        if (
            result.disposition is Disposition.UNCERTAIN
            and failures.attempts >= self._retry.max_attempts
        ):
            self._enter_halt(_Halt(kind))
            return
        delay = backoff_delay(failures.attempts, self._retry, self._rng)
        if result.retry_after is not None:
            delay = max(delay, result.retry_after)  # honour the server, never retry sooner
        self._schedule(delay, failures.attempts)
        _logger.warning(
            "delivery not confirmed (%s), attempt %d; retrying in %.1fs",
            kind.value,
            failures.attempts,
            delay,
        )

    def _schedule(self, delay: float, attempts: int) -> None:
        self._sched.next_attempt = self._clock() + delay
        stalled = attempts >= self._retry.max_attempts
        self._state = PipelineState.STALLED if stalled else PipelineState.BACKING_OFF
        if stalled and attempts == self._retry.max_attempts:
            _logger.error(
                "delivery stalled after %d consecutive failures; retrying every %.0fs, "
                "nothing is being dropped",
                attempts,
                self._retry.max_delay_seconds,
            )

    def _enter_halt(self, halt: _Halt) -> None:
        self._halt = halt
        self._state = PipelineState.HALTED
        _logger.error(
            "delivery HALTED: %s (%d events unconfirmed, checkpoints unchanged). %s",
            halt.kind.value,
            self.pending_events,
            operator_action(halt, self._source_apps),
        )

    # --- observability -----------------------------------------------------------------------

    def publish(self, *, force: bool = False) -> None:
        """Refresh the gauges and (rate-limited unless ``force``) the status file."""
        work = self._work
        paused = work is not None or self._state is PipelineState.HALTED
        wait = max(self._sched.next_attempt - self._clock(), 0.0) if work is not None else 0.0
        m = self._metrics
        m.set_gauge(Gauge.PENDING_EVENTS, self.pending_events)
        m.set_gauge(Gauge.IN_FLIGHT_LINES, sum(s.tailer.in_flight for s in self._sources))
        m.set_gauge(Gauge.POLLING_PAUSED, 1 if paused else 0)
        m.set_gauge(Gauge.CONSECUTIVE_FAILURES, self._sched.failures.attempts)
        m.set_gauge(Gauge.NEXT_ATTEMPT_IN_SECONDS, round(wait, 1))
        m.set_gauge(Gauge.EFFECTIVE_BATCH_LIMIT, work.limit if work else self._batch_size)
        problems = [
            {"source": s.name, "problems": sorted(k.value for k in self._problems[id(s)])}
            for s in self._sources
            if self._problems.get(id(s))
        ]
        m.set_gauge(Gauge.SOURCES_WITH_PROBLEMS, len(problems))
        if self._status is None:
            return
        halt = self._halt
        document: dict[str, Any] = {
            "state": self._state.value,
            "halt_reason": halt.kind.value if halt else None,
            "operator_action": operator_action(halt, self._source_apps) if halt else None,
            "last_failure": self._sched.failures.last.value if self._sched.failures.last else None,
            "rejected_fields": list(halt.rejected_fields) if halt else [],
            "source_problems": problems,
            "process": dict(self._process),
            "counters_scope": "this_process_only",
            **m.snapshot(),
        }
        lifecycle = str(self._process.get("lifecycle", ""))
        # A change of state, lifecycle or the number of problem sources is written at once.
        key = f"{self._state.value}/{lifecycle}/{len(problems)}"
        self._status.write(document, state=key, force=force)
