"""Day 13 Stage 5: how the provisional ``web.*`` thresholds behave on realistic traffic patterns.

Each pattern is sent by genuine HTTP from its OWN lab container (so its own source address: the
rules count per source IP) to the real nginx, delivered through the real collector, stored by the
real backend. Per pattern the test measures what the rule measures (404 hits and distinct paths
inside a sliding window), checks that the model reproduces what the real backend decided at the
default parameters, and then sweeps candidate parameters over the measured data.

The benign patterns are SYNTHETIC but modelled on how real sites behave (a page with broken
assets, a crawler with a stale sitemap, a client retrying one missing file). They justify a
recommendation, not a claim about production false-positive rates. Results go to ``observe``.

Run with ``SOC_LAB_LABEL_VALUE=collector-day13 pytest -m lab tests/lab/test_82_web_thresholds.py``.
"""

import json
import os
import time
from collections import Counter, deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import pytest

from tests.lab.labkit.env import BACKEND, UBUNTU_IMAGE, Lab
from tests.lab.labkit.web import ACCESS, WebTarget
from tests.lab.scenario import observe

pytestmark = pytest.mark.skipif(
    os.environ.get("SOC_LAB_LABEL_VALUE") != "collector-day13",
    reason="Day 13 lab: set SOC_LAB_LABEL_VALUE=collector-day13",
)

SLOW_INTERVAL = 25.0  # seconds between requests of the slow prober
SLOW_COUNT = 18  # 18 requests over 7.5 minutes: at most 13 in any 5-minute window
WINDOW = 300

# Sent from inside each container. One request per connection, with an optional pause.
PACED = r"""
import json, socket, sys, time
spec = json.loads(sys.argv[1])
for path in spec["paths"]:
    s = socket.create_connection((spec["host"], 8080), 5)
    s.settimeout(5)
    s.sendall(("GET %s HTTP/1.1\r\nHost: lab.test\r\nUser-Agent: %s\r\nConnection: close\r\n\r\n"
               % (path, spec["agent"])).encode())
    try:
        s.recv(200)
    except OSError:
        pass
    s.close()
    time.sleep(spec["delay"])
"""

BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
SCANNER_UA = "Mozilla/5.0 (compatible; labscan/1.0)"  # deliberately NOT a known scanner string


@dataclass(frozen=True)
class Pattern:
    name: str
    malicious: bool
    paths: list[str]
    delay: float
    agent: str
    background: bool = False  # started first and awaited last (the slow prober)


def plans() -> list[Pattern]:
    assets = [f"/assets/img-{i:02d}.png" for i in range(12)]
    sitemap = [f"/blog/old-post-{i:02d}.html" for i in range(20)]
    live = ["/", "/ok", "/index.html", "/static/app.js"]
    crawl: list[str] = []
    for i, page in enumerate(sitemap):  # 200 pages mixed with 20 stale ones
        crawl += [live[i % 4]] * 9 + [page]
    return [
        # Benign.
        Pattern("broken_link_burst", False, assets * 3, 0.05, BROWSER),  # a page reloaded 3x
        Pattern("crawler_stale_sitemap", False, crawl, 0.2, CRAWLER),
        Pattern("one_missing_path_retried", False, ["/favicon.ico"] * 150, 0.05, BROWSER),
        Pattern("typo_hunter", False, [f"/blog/typo-{i}" for i in range(6)], 1.0, BROWSER),
        # Malicious, from the most to the least conspicuous.
        Pattern("scan_fast_150", True, [f"/s/{i:03d}.php" for i in range(150)], 0.02, SCANNER_UA),
        Pattern("scan_fast_30", True, [f"/s/{i:03d}.php" for i in range(30)], 0.02, SCANNER_UA),
        Pattern("scan_careful_9", True, [f"/s/{i:03d}.php" for i in range(9)], 0.5, SCANNER_UA),
        Pattern(
            "scan_slow",
            True,
            [f"/low/{i:03d}.php" for i in range(SLOW_COUNT)],
            SLOW_INTERVAL,
            SCANNER_UA,
            background=True,
        ),
    ]


@dataclass
class Observed:
    ip: str
    times: list[datetime] = field(default_factory=list)  # every 404, oldest first
    paths: list[str] = field(default_factory=list)
    events: int = 0


def peak(times: list[datetime], paths: list[str], window: int) -> tuple[int, int]:
    """The most 404 hits, and the most distinct paths, inside any one window (the rule's input)."""
    queue: deque[int] = deque()
    counts: Counter[str] = Counter()
    best_hits = best_distinct = 0
    for index, moment in enumerate(times):
        queue.append(index)
        counts[paths[index]] += 1
        while moment - times[queue[0]] > timedelta(seconds=window):
            gone = queue.popleft()
            counts[paths[gone]] -= 1
            if not counts[paths[gone]]:
                del counts[paths[gone]]
        best_hits = max(best_hits, len(queue))
        best_distinct = max(best_distinct, len(counts))
    return best_hits, best_distinct


def would_fire(
    times: list[datetime], paths: list[str], window: int, min_hits: int, min_distinct: int
) -> bool:
    """The rule's trigger: some window holds >= min_hits 404s over >= min_distinct paths."""
    queue: deque[int] = deque()
    counts: Counter[str] = Counter()
    for index, moment in enumerate(times):
        queue.append(index)
        counts[paths[index]] += 1
        while moment - times[queue[0]] > timedelta(seconds=window):
            gone = queue.popleft()
            counts[paths[gone]] -= 1
            if not counts[paths[gone]]:
                del counts[paths[gone]]
        if len(queue) >= min_hits and len(counts) >= min_distinct:
            return True
    return False


@pytest.fixture(scope="module")
def measured(lab: Lab, nginx_ubuntu: WebTarget) -> Iterator[dict[str, Observed]]:
    target = nginx_ubuntu
    if target.alive():
        target.signal("TERM")
        target.exit_code()
    key = lab.new_ingest_key(allowed_apps=["nginx"])
    pattern_list = plans()
    containers: dict[str, str] = {}
    for pattern in pattern_list:
        name = f"soccollab-thr-{pattern.name.replace('_', '-')}"[:60]
        lab.run(name, UBUNTU_IMAGE, role="idle")
        containers[pattern.name] = name
    host = target.ip()
    started = time.monotonic()
    for pattern in pattern_list:  # the slow prober first: it runs in the background
        spec = json.dumps({"host": host, "paths": pattern.paths, "delay": pattern.delay, "agent": pattern.agent})  # fmt: skip
        if pattern.background:
            lab.docker.call("exec", "-d", containers[pattern.name], "python3", "-c", PACED, spec)
    for pattern in pattern_list:
        if pattern.background:
            continue
        spec = json.dumps({"host": host, "paths": pattern.paths, "delay": pattern.delay, "agent": pattern.agent})  # fmt: skip
        lab.exec(containers[pattern.name], ["python3", "-c", PACED, spec], timeout=900)
    remaining = SLOW_COUNT * SLOW_INTERVAL + 20 - (time.monotonic() - started)
    if remaining > 0:
        time.sleep(remaining)  # the slow prober finishes in the background
    target.configure_web(key, sources=[(ACCESS, "nginx_access")], from_start=True)
    target.wipe_collector_state()
    target.start_collector()
    time.sleep(5)
    deadline = time.monotonic() + 240
    results: dict[str, Observed] = {}
    while time.monotonic() < deadline:
        results = {}
        for pattern in pattern_list:
            ip = target.ip(containers[pattern.name])
            seen = Observed(ip)
            for e in lab.events(action="http_request", source_ip=ip):
                meta = e["metadata"]
                if meta.get("status_code") == 404:
                    seen.times.append(datetime.fromisoformat(e["timestamp"]))
                    seen.paths.append(str(meta.get("path")))
                seen.events += 1
            order = sorted(range(len(seen.times)), key=lambda i: seen.times[i])
            seen.times = [seen.times[i] for i in order]
            seen.paths = [seen.paths[i] for i in order]
            results[pattern.name] = seen
        wanted = {p.name: len([x for x in p.paths if x not in LIVE]) for p in pattern_list}
        if all(len(results[n].times) >= c for n, c in wanted.items()):
            break
        time.sleep(5)
    yield results
    if target.alive():
        target.signal("TERM")
        target.exit_code()
    for name in containers.values():
        lab.docker.call("rm", "-f", "-v", name, check=False)


LIVE = ("/", "/ok", "/index.html", "/static/app.js")  # answered 200: not an event under emit=errors


def test_every_pattern_was_delivered_completely(measured: dict[str, Observed]) -> None:
    for pattern in plans():
        wanted = [x for x in pattern.paths if x not in LIVE]
        got = len(measured[pattern.name].times)
        assert got == len(wanted), (pattern.name, got, len(wanted))


def test_the_slow_prober_really_was_slow(measured: dict[str, Observed]) -> None:
    slow = measured["scan_slow"]
    span = (slow.times[-1] - slow.times[0]).total_seconds()
    hits, distinct = peak(slow.times, slow.paths, WINDOW)
    observe("thresholds.slow", {"span_seconds": span, "peak_hits_in_5min": hits, "peak_distinct": distinct})  # fmt: skip
    assert span > WINDOW  # it outlasts the rule's window
    # 300 s / 25 s is 12 intervals, so a window that includes both ends holds 13 requests.
    assert hits <= WINDOW // int(SLOW_INTERVAL) + 1
    assert hits < 15  # below the default first tier


def test_the_model_reproduces_what_the_real_backend_decided(
    lab: Lab, measured: dict[str, Observed]
) -> None:
    """Defaults are 15 hits, 10 distinct paths, 300 s. The model must agree with the real rule."""
    lab.exec(BACKEND, ["python", "-m", "app.cli", "detect"])
    alerts = lab.api("GET", "/alerts?limit=200&rule_key=web.not_found_scan").json()["items"]
    alerted = {ip for a in alerts for ip in a["entities"]["ips"]}
    for name, seen in measured.items():
        predicted = would_fire(seen.times, seen.paths, WINDOW, 15, 10)
        observe(f"thresholds.default.{name}", {"fired": seen.ip in alerted, "predicted": predicted, "peak": peak(seen.times, seen.paths, WINDOW)})  # fmt: skip
        assert (seen.ip in alerted) == predicted, (name, seen.ip in alerted, predicted)
    suspicious = lab.api("GET", "/alerts?limit=200&rule_key=web.suspicious_requests").json()["items"]  # fmt: skip
    flagged = {ip for a in suspicious for ip in a["entities"]["ips"]}
    ours = {seen.ip for seen in measured.values()}
    observe("thresholds.suspicious_requests_on_these_patterns", sorted(ours & flagged))
    assert not (ours & flagged), "no pattern here contains a traversal, sensitive or scanner string"


def test_threshold_sweep_over_the_measured_traffic(measured: dict[str, Observed]) -> None:
    """For each candidate (min_hits, min_distinct): which patterns fire. Written to the report."""
    plan = {p.name: p.malicious for p in plans()}
    table: dict[str, dict[str, Any]] = {}
    for hits in (15, 20, 30, 50):
        for distinct in (10, 15, 20, 30):
            fired = [n for n, s in measured.items() if would_fire(s.times, s.paths, WINDOW, hits, distinct)]  # fmt: skip
            table[f"hits>={hits},distinct>={distinct}"] = {
                "false_positives": sorted(n for n in fired if not plan[n]),
                "detected": sorted(n for n in fired if plan[n]),
                "missed": sorted(n for n, bad in plan.items() if bad and n not in fired),
            }
    observe("thresholds.sweep", table)
    observe("thresholds.peaks", {n: peak(s.times, s.paths, WINDOW) for n, s in measured.items()})
    # The one claim the rule's design makes, whatever the numbers: one missing path is no scan.
    one = measured["one_missing_path_retried"]
    assert not would_fire(one.times, one.paths, WINDOW, 1, 2)
