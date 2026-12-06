"""Web rules over nginx ``http_request`` events (ADR-0015, decision 1).

Scope. Every rule counts only events with ``category == web`` and ``action == http_request``:
the access-log request events. Error-log events (``nginx_error``) describe the same requests from
the server's side and would double count; login-path failures (``web_login``) feed the
authentication rules instead. The source IP is the collector's ``$remote_addr``: forwarded-for
headers are never read, here or in the collector.

Inputs and bounds. A path is at most 512 characters and a user agent at most 256 (the collector
and ``normalize_event`` both enforce this). Matching is linear in that bound: the path is
percent-decoded at most twice, lower-cased, then checked with ``str`` operations and set lookups
only. There is no regular expression over request data, so there is nothing to backtrack.

What these rules cannot see. Only the **path** and the user agent reach the rules, not the query
string: a traversal or injection carried in a parameter (``?file=../../etc/passwd``) is not
matched. A request nginx answered with 200 is invisible unless the collector runs with
``emit = "all"`` (the default emits only status >= 400), so probes that succeed are not detected
in the default configuration. A user agent is chosen by the client: a scanner that renames itself
is not matched, and a match is a weak signal on its own.

Thresholds are **provisional** (ADR-0015): they come from reasoning about internet-facing
background noise and the synthetic baseline, not from production traffic, and must be tuned
against real logs before being relied on. Everything below is configurable per rule.
"""

from collections import deque
from collections.abc import Sequence
from datetime import datetime, timedelta
from enum import StrEnum
from itertools import groupby

from pydantic import Field

from app.modules.detection.normalization import NormalizedEvent
from app.modules.detection.rules.base import (
    Detection,
    Rule,
    RuleParams,
    WindowSeconds,
    cap_ids,
    distinct_sorted,
)
from app.modules.detection.rules.volume import VolumeParams, _PerIpBurst
from app.modules.detection.severity import SeverityPolicy, policy
from app.modules.detection.windows import find_bursts
from app.modules.events.schemas import Category, Severity

ACTION_HTTP_REQUEST = "http_request"
MAX_DISTINCT_PATHS = 10_000


class SignatureFamily(StrEnum):
    TRAVERSAL = "traversal"
    SENSITIVE_FILE = "sensitive_file"
    PROBE_PATH = "probe_path"
    SCANNER_AGENT = "scanner_agent"


# --- signatures: data, not code. Every entry is matched with str operations only. ------------

# A path segment that is exactly one of these (after decoding and lower-casing).
SENSITIVE_SEGMENTS = frozenset(
    {
        ".env", ".git", ".svn", ".hg", ".aws", ".ssh", ".htpasswd", ".htaccess", ".npmrc",
        ".bash_history", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "wp-config.php",
    }
)  # fmt: skip
# A path segment starting with one of these (backups such as ``.env.local``, ``wp-config.php.bak``).
SENSITIVE_SEGMENT_PREFIXES = (".env.", "wp-config.")
# A substring of the decoded path.
SENSITIVE_SUBSTRINGS = ("/etc/passwd", "/etc/shadow", "/proc/self/", "/latest/meta-data")
# The decoded path starts with one of these: well-known exploit and admin-interface probes. Login
# pages that real users visit (``/wp-login.php``, ``/login``) are deliberately not listed.
PROBE_PREFIXES = (
    "/phpmyadmin", "/pma/", "/vendor/phpunit", "/cgi-bin/", "/actuator", "/boaform/", "/hnap1",
    "/solr/admin", "/manager/html", "/jmx-console", "/wp-admin/setup-config.php",
)  # fmt: skip
# Lower-case substrings of the user agent: tools whose purpose is scanning. Generic HTTP clients
# (curl, python-requests, Go-http-client) are deliberately not listed: they are mostly benign.
SCANNER_AGENTS = (
    "sqlmap", "nikto", "masscan", "zgrab", "gobuster", "dirbuster", "dirb/", "wpscan", "nuclei",
    "ffuf", "feroxbuster", "nmap scripting engine", "acunetix", "netsparker", "openvas", "nessus",
    "havij", "jaeles", "zmeu", "projectdiscovery",
)  # fmt: skip
_DECODE_ROUNDS = 2


def decode_path(path: str) -> str:
    """Percent-decode at most twice (``%252e`` is a double-encoded dot), lower-case, fix slashes.

    Bounded: ``path`` is at most 512 characters, so this is a constant amount of work.
    """
    text = path
    for _ in range(_DECODE_ROUNDS):
        decoded = _percent_decode(text)
        if decoded == text:
            break
        text = decoded
    return text.lower().replace("\\", "/")


_HEX = frozenset("0123456789abcdefABCDEF")


def _percent_decode(text: str) -> str:
    """``%XX`` escapes decoded as UTF-8 (invalid bytes replaced). Linear time, never raises.

    Written here rather than imported from ``urllib.parse``: this package may not import
    network-capable modules (ADR-0003, enforced by ``test_no_command_execution``).
    """
    if "%" not in text:
        return text
    out: list[str] = []
    pending = bytearray()
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if char == "%" and index + 2 < size and text[index + 1] in _HEX and text[index + 2] in _HEX:
            pending.append(int(text[index + 1 : index + 3], 16))
            index += 3
            continue
        if pending:
            out.append(pending.decode("utf-8", errors="replace"))
            pending.clear()
        out.append(char)
        index += 1
    if pending:
        out.append(pending.decode("utf-8", errors="replace"))
    return "".join(out)


def classify_request(path: str | None, user_agent: str | None) -> frozenset[SignatureFamily]:
    """Which signature families a request matches. Pure, bounded, never raises."""
    found: set[SignatureFamily] = set()
    if path:
        text = decode_path(path)
        segments = text.split("/")
        if any(s == ".." or s.startswith("..;") for s in segments):
            found.add(SignatureFamily.TRAVERSAL)
        if any(
            s in SENSITIVE_SEGMENTS or s.startswith(SENSITIVE_SEGMENT_PREFIXES) for s in segments
        ) or any(marker in text for marker in SENSITIVE_SUBSTRINGS):
            found.add(SignatureFamily.SENSITIVE_FILE)
        if text.startswith(PROBE_PREFIXES):
            found.add(SignatureFamily.PROBE_PATH)
    if user_agent:
        agent = user_agent.lower()
        if any(token in agent for token in SCANNER_AGENTS):
            found.add(SignatureFamily.SCANNER_AGENT)
    return frozenset(found)


def is_http_request(event: NormalizedEvent) -> bool:
    return event.category is Category.WEB and event.action == ACTION_HTTP_REQUEST


# --- web.suspicious_requests -------------------------------------------------------------------


class SuspiciousParams(RuleParams):
    window_seconds: WindowSeconds = 300
    # Which signature families count. Drop ``scanner_agent`` or ``probe_path`` to quiet a noisy
    # environment without disabling the rule.
    families: tuple[SignatureFamily, ...] = Field(
        default=tuple(SignatureFamily), min_length=1, max_length=len(SignatureFamily)
    )
    severity: SeverityPolicy


class SuspiciousRequests(Rule[SuspiciousParams]):
    key = "web.suspicious_requests"
    name = "Suspicious web requests"
    description = (
        "Requests from one source IP that match path-traversal, sensitive-file, well-known "
        "probe-path or scanner user-agent signatures (nginx http_request events). Only the path "
        "and user agent are inspected, not the query string; with the collector's default "
        "emit policy, requests answered with a success status are not visible. A user agent is "
        "client-chosen. Thresholds are provisional: tune them against real traffic."
    )
    params_model = SuspiciousParams
    categories = frozenset({Category.WEB})

    def default_params(self) -> SuspiciousParams:
        return SuspiciousParams(
            window_seconds=300,
            severity=policy((3, Severity.LOW), (10, Severity.MEDIUM), (50, Severity.HIGH)),
        )

    def lookback(self, params: SuspiciousParams) -> timedelta:
        return timedelta(seconds=params.window_seconds)

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: SuspiciousParams, now: datetime
    ) -> list[Detection]:
        _ = now
        wanted = frozenset(params.families)
        window = timedelta(seconds=params.window_seconds)
        threshold = params.severity.tiers[0].min_count
        matched: list[tuple[NormalizedEvent, frozenset[SignatureFamily]]] = []
        for event in events:
            if not is_http_request(event):
                continue
            hit = classify_request(event.http_path, event.user_agent) & wanted
            if hit:
                matched.append((event, hit))
        matched.sort(key=lambda pair: (pair[0].source_ip, pair[0].timestamp, pair[0].id))
        out: list[Detection] = []
        for ip, grouped in groupby(matched, key=lambda pair: pair[0].source_ip):
            group = list(grouped)
            for burst in find_bursts([e.timestamp for e, _ in group], window, threshold):
                part = group[burst.start : burst.stop]
                hits = [e for e, _ in part]
                families = sorted({f.value for _, fam in part for f in fam})
                classified = params.severity.classify(len(hits), noun="suspicious requests")
                if classified is None:  # pragma: no cover - find_bursts guarantees the threshold
                    continue
                severity, reason = classified
                out.append(
                    Detection(
                        rule_key=self.key,
                        entity_key=f"ip:{ip}",
                        title=f"{len(hits)} suspicious web requests from {ip}",
                        description=(
                            f"{len(hits)} requests from {ip} matched suspicious-request "
                            f"signatures ({', '.join(families)}) between "
                            f"{hits[0].timestamp.isoformat()} and {hits[-1].timestamp.isoformat()} "
                            f"(window {params.window_seconds}s)."
                        ),
                        severity=severity,
                        severity_reason=reason,
                        first_seen=hits[0].timestamp,
                        last_seen=hits[-1].timestamp,
                        count=len(hits),
                        window=window,
                        ips=(ip,),
                        users=(),
                        evidence_event_ids=cap_ids(hits),
                        details={"families": ",".join(families)},
                    )
                )
        return out


# --- web.not_found_scan ------------------------------------------------------------------------


class NotFoundParams(RuleParams):
    window_seconds: WindowSeconds = 300
    # The justification of the rule: one broken asset retried in a loop is many 404s for ONE
    # path and is not a scan. A scan walks many different paths.
    min_distinct_paths: int = Field(default=10, ge=2, le=MAX_DISTINCT_PATHS)
    # Severity ladder on the number of 404 responses; the first tier is also the minimum count.
    severity: SeverityPolicy


class NotFoundScan(Rule[NotFoundParams]):
    key = "web.not_found_scan"
    name = "Repeated 404 responses across many paths"
    description = (
        "One source IP receiving many 404 responses for at least min_distinct_paths different "
        "paths within the window (nginx http_request events): forced browsing or a content "
        "scanner. Repeated 404s for the same path are not counted as a scan. Paths differing "
        "only in their query string count as one path. Thresholds are provisional."
    )
    params_model = NotFoundParams
    categories = frozenset({Category.WEB})

    def default_params(self) -> NotFoundParams:
        return NotFoundParams(
            window_seconds=300,
            min_distinct_paths=10,
            severity=policy((15, Severity.LOW), (60, Severity.MEDIUM), (300, Severity.HIGH)),
        )

    def lookback(self, params: NotFoundParams) -> timedelta:
        return timedelta(seconds=params.window_seconds)

    @staticmethod
    def _bursts(
        group: Sequence[NormalizedEvent], window: timedelta, min_hits: int, min_distinct: int
    ) -> list[tuple[int, int]]:
        """Runs ``[start, stop)`` with >= min_hits 404s over >= min_distinct paths in ``window``.

        A sliding window with a path counter; once the condition holds the run absorbs every
        further event within ``window`` of the previous one (one continuing scan is one
        detection), then the window restarts. O(n).
        """
        runs: list[tuple[int, int]] = []
        counts: dict[str, int] = {}
        queue: deque[int] = deque()
        index = 0
        while index < len(group):
            event = group[index]
            path = event.http_path or ""
            counts[path] = counts.get(path, 0) + 1
            queue.append(index)
            while event.timestamp - group[queue[0]].timestamp > window:
                gone = group[queue.popleft()].http_path or ""
                counts[gone] -= 1
                if not counts[gone]:
                    del counts[gone]
            if len(queue) >= min_hits and len(counts) >= min_distinct:
                start, stop = queue[0], index + 1
                while (
                    stop < len(group)
                    and group[stop].timestamp - group[stop - 1].timestamp <= window
                ):
                    stop += 1
                runs.append((start, stop))
                counts.clear()
                queue.clear()
                index = stop
                continue
            index += 1
        return runs

    def evaluate(
        self, events: Sequence[NormalizedEvent], params: NotFoundParams, now: datetime
    ) -> list[Detection]:
        _ = now
        window = timedelta(seconds=params.window_seconds)
        min_hits = params.severity.tiers[0].min_count
        selected = sorted(
            (e for e in events if is_http_request(e) and e.http_status == 404 and e.http_path),
            key=lambda e: (e.source_ip, e.timestamp, e.id),
        )
        out: list[Detection] = []
        for ip, grouped in groupby(selected, key=lambda e: e.source_ip):
            group = list(grouped)
            for start, stop in self._bursts(group, window, min_hits, params.min_distinct_paths):
                hits = group[start:stop]
                distinct = len({e.http_path for e in hits})
                classified = params.severity.classify(len(hits), noun="404 responses")
                if classified is None:  # pragma: no cover - the run has at least min_hits
                    continue
                severity, reason = classified
                out.append(
                    Detection(
                        rule_key=self.key,
                        entity_key=f"ip:{ip}",
                        title=f"{len(hits)} not-found responses across {distinct} paths for {ip}",
                        description=(
                            f"{ip} received {len(hits)} 404 responses for {distinct} distinct "
                            f"paths between {hits[0].timestamp.isoformat()} and "
                            f"{hits[-1].timestamp.isoformat()} (window {params.window_seconds}s, "
                            f"at least {params.min_distinct_paths} distinct paths required)."
                        ),
                        severity=severity,
                        severity_reason=reason,
                        first_seen=hits[0].timestamp,
                        last_seen=hits[-1].timestamp,
                        count=len(hits),
                        window=window,
                        ips=(ip,),
                        users=(),
                        evidence_event_ids=cap_ids(hits),
                        details={"distinct_paths": distinct},
                    )
                )
        return out


# --- web.server_errors -------------------------------------------------------------------------


class ServerErrors(_PerIpBurst):
    key = "web.server_errors"
    name = "Burst of web server errors"
    description = (
        "Many 5xx responses served to one source IP within the window (nginx http_request "
        "events). A burst of 5xx is as often an outage or a deployment fault as an attack, which "
        "is why this rule ships disabled: enable it where that signal is wanted and tune the "
        "thresholds. Thresholds are provisional."
    )
    noun = "5xx responses"
    summary = "server error responses"
    categories = frozenset({Category.WEB})
    enabled_by_default = False

    def matches(self, event: NormalizedEvent, params: VolumeParams) -> bool:
        status = event.http_status
        return (
            is_http_request(event)
            and status is not None
            and 500 <= status <= 599
            and super().matches(event, params)
        )

    def default_params(self) -> VolumeParams:
        return VolumeParams(
            window_seconds=300,
            severity=policy((20, Severity.LOW), (100, Severity.MEDIUM), (500, Severity.HIGH)),
        )


__all__ = [
    "NotFoundScan",
    "ServerErrors",
    "SignatureFamily",
    "SuspiciousRequests",
    "classify_request",
    "decode_path",
    "distinct_sorted",
]
