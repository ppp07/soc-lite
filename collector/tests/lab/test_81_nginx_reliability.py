"""Day 13 Stage 5: nginx log rotation, delivery failure and recovery, least privilege.

Same standards as Day 12, against a genuine nginx (Ubuntu 24.04 / nginx 1.24.0 and Rocky Linux 9 /
nginx 1.20.1) writing real log files. Every request carries a unique number in its path
(``/<prefix>n0007``), so "which requests reached the real backend" is answered exactly through the
real events API: no event missing and none stored twice. Requests are sent over the loopback of
the nginx container itself, so they still work while that container is cut off from the network.

Run with ``SOC_LAB_LABEL_VALUE=collector-day13 pytest -m lab tests/lab/test_81_nginx_reliability.py``.
"""

import json
import os
import secrets
import time
from collections import Counter
from collections.abc import Iterator
from typing import Any

import pytest

from tests.lab.labkit.dockerctl import PREFIX
from tests.lab.labkit.env import (
    BACKEND,
    CLIENT,
    MONGO,
    NETWORK,
    NGINX_ROCKY_IMAGE,
    NGINX_UBUNTU_IMAGE,
    WEB_CANDIDATE_CAPS,
    WEB_CAPS,
    Lab,
)
from tests.lab.labkit.target import STATE_DIR, TLS_URL, wait_until
from tests.lab.labkit.web import ACCESS, ERROR, STOCK_TEMPLATE, WebTarget
from tests.lab.labkit.webtraffic import Traffic
from tests.lab.scenario import observe, wait_delivered

pytestmark = pytest.mark.skipif(
    os.environ.get("SOC_LAB_LABEL_VALUE") != "collector-day13",
    reason="Day 13 lab: set SOC_LAB_LABEL_VALUE=collector-day13",
)

HEALTH = [
    "python",
    "-c",
    "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=2)",
]
PID = "/run/nginx.pid"
# Ubuntu's logrotate postrotate is `invoke-rc.d nginx rotate`, which a container without an init
# system refuses (policy-rc.d). The lab runs the package's own logrotate file with ONLY that
# command replaced by what the init script does: send USR1 to the master process.
LOGROTATE_UBUNTU = (
    "sed 's|invoke-rc.d nginx rotate >/dev/null 2>&1|kill -USR1 $(cat /run/nginx.pid)|' "
    "/etc/logrotate.d/nginx > /tmp/nginx-lab.conf && logrotate -f -s /tmp/lr.state /tmp/nginx-lab.conf"
)
LOGROTATE_ROCKY = "logrotate -f -s /tmp/lr.state /etc/logrotate.d/nginx"


def tag() -> str:
    return "w" + secrets.token_hex(3)


# --- helpers -----------------------------------------------------------------------------------


class Rot:
    """Numbered requests, rotation the way logrotate and nginx do it, exact accounting."""

    def __init__(self, lab: Lab, target: WebTarget) -> None:
        self.lab, self.t = lab, target

    def emit(self, prefix: str, first: int, count: int) -> list[str]:
        """``count`` numbered 404 requests over the container's own loopback; their paths."""
        tr = Traffic(self.t.container, {"4": "127.0.0.1"}, {"4": "127.0.0.1"})
        paths = [f"/{prefix}n{n:04d}" for n in range(first, first + count)]
        for path in paths:
            tr.get("numbered", path)
        tr.run(self.lab)
        odd = Counter(s.status for s in tr.sent if s.status != 404)
        assert not odd, f"the generator did not produce {count} real 404s: {odd}"
        return paths

    def stored(self, prefix: str) -> list[str]:
        mine = f"/{prefix}n"
        return sorted(
            str(e["metadata"]["path"])
            for e in self.lab.events(action="http_request")
            if str(e["metadata"].get("path", "")).startswith(mine)
        )

    def summary(self) -> str:
        s = self.t.status()
        return (
            f"alive={self.t.alive()} state={s.get('state')} halt={s.get('halt_reason')} "
            f"problems={s.get('source_problems')} counters={s.get('counters')} :: "
            f"{self.t.run_log()[-700:]}"
        )

    def assert_exactly(self, prefix: str, expected: list[str], timeout: float = 60.0) -> None:
        ok = wait_until(lambda: self.stored(prefix) == sorted(expected), timeout, interval=1.0)
        got, want = Counter(self.stored(prefix)), Counter(expected)
        assert ok, (
            f"missing={sorted((want - got).elements())[:8]} extra={sorted((got - want).elements())[:8]}"
            f"\ncollector: {self.summary()}"
        )
        assert not [p for p, n in got.items() if n > 1], "an event was stored twice"

    # rotation, as nginx and logrotate do it
    def usr1(self) -> None:
        self.t.sh(f"kill -USR1 $(cat {PID})")
        time.sleep(0.6)

    def rename_rotate(self, keep: int = 5) -> None:
        steps = [f"[ ! -e {ACCESS}.{n} ] || mv {ACCESS}.{n} {ACCESS}.{n + 1}" for n in range(keep - 1, 0, -1)]  # fmt: skip
        self.t.sh("; ".join([*steps, f"mv {ACCESS} {ACCESS}.1"]))
        self.usr1()
        assert wait_until(lambda: self.t.sh(f"test -f {ACCESS}", check=False).returncode == 0, 10)

    def copytruncate(self, name: str) -> None:
        self.t.sh(f"cp {ACCESS} {ACCESS}.{name} && : > {ACCESS}")

    def real_logrotate(self) -> None:
        script = LOGROTATE_UBUNTU if self.t.distro == "ubuntu" else LOGROTATE_ROCKY
        out = self.t.sh(f"{script} 2>&1; echo rc=$?")
        assert "rc=0" in str(out.stdout), out.stdout
        time.sleep(0.6)


def checkpoint_offset(t: WebTarget, path: str = ACCESS) -> int:
    out = t.sh(f"cat {STATE_DIR}/checkpoint.json", user="soc-collector", check=False).stdout
    document = json.loads(out)
    return int(document["sources"][path]["offset"])


def log_size(t: WebTarget, path: str = ACCESS) -> int:
    return int(t.sh(f"stat -c %s {path}").stdout.strip())


def counters(t: WebTarget) -> dict[str, Any]:
    found: dict[str, Any] = t.status().get("counters", {})
    return found


def start_fresh(lab: Lab, t: WebTarget, key: str | None = None, **kw: Any) -> str:
    """A collector with its own key and the access log only, caught up to its end."""
    if t.alive():
        t.signal("CONT")
        t.signal("TERM")
        t.exit_code()
    api_key = key or lab.new_ingest_key(allowed_apps=["nginx"])
    t.configure_web(api_key, sources=[(ACCESS, "nginx_access")], from_start=False, **kw)
    t.wipe_collector_state()
    t.start_collector()
    return api_key


def settle(t: WebTarget) -> None:
    time.sleep(1.5)
    wait_delivered(t, at_least=1)


def stop_collector(t: WebTarget) -> None:
    if t.alive():
        t.signal("CONT")
        t.signal("TERM")
        t.exit_code()


@pytest.fixture(scope="module", params=["ubuntu", "rocky"])
def web(request: pytest.FixtureRequest, lab: Lab) -> Iterator[WebTarget]:
    target: WebTarget = request.getfixturevalue(f"nginx_{request.param}")
    yield target
    stop_collector(target)


@pytest.fixture
def rot(lab: Lab, web: WebTarget) -> Iterator[Rot]:
    start_fresh(lab, web)
    r = Rot(lab, web)
    r.emit(tag(), 0, 1)  # something delivered, so ``settle`` has a baseline
    settle(web)
    yield r
    stop_collector(web)


# --- 1. rotation ---------------------------------------------------------------------------------


def test_usr1_reopen_in_place_keeps_the_same_file_and_loses_nothing(rot: Rot) -> None:
    p = tag()
    first = rot.emit(p, 0, 15)
    rot.assert_exactly(p, first)
    inode = rot.t.sh(f"stat -c %i {ACCESS}").stdout.strip()
    rot.usr1()  # reopen without renaming: same inode, nginx simply opens the file again
    assert rot.t.sh(f"stat -c %i {ACCESS}").stdout.strip() == inode
    second = rot.emit(p, 15, 15)
    rot.assert_exactly(p, first + second)
    assert counters(rot.t)["rotation_gaps"] == 0


def test_rename_create_and_usr1_while_caught_up_loses_and_duplicates_nothing(rot: Rot) -> None:
    p = tag()
    first = rot.emit(p, 0, 20)
    rot.assert_exactly(p, first)
    settle(rot.t)
    rot.rename_rotate()
    second = rot.emit(p, 20, 20)
    rot.assert_exactly(p, first + second)
    assert counters(rot.t)["rotation_gaps"] == 0
    assert rot.t.status()["source_problems"] == []


def test_rename_rotation_with_an_unread_tail_drains_the_old_file_first(rot: Rot) -> None:
    p = tag()
    a = rot.emit(p, 0, 10)
    rot.assert_exactly(p, a)
    settle(rot.t)
    rot.t.signal("STOP")  # not reading while the tail grows and the file is rotated
    try:
        b = rot.emit(p, 10, 15)
        rot.rename_rotate()
        c = rot.emit(p, 25, 10)
    finally:
        rot.t.signal("CONT")
    rot.assert_exactly(p, a + b + c)
    assert counters(rot.t)["rotation_gaps"] == 0


def test_copytruncate_while_caught_up_loses_nothing(rot: Rot) -> None:
    p = tag()
    a = rot.emit(p, 0, 20)
    rot.assert_exactly(p, a)
    settle(rot.t)
    rot.copytruncate("1")
    b = rot.emit(p, 20, 20)
    rot.assert_exactly(p, a + b)
    assert counters(rot.t)["rotation_gaps"] == 0


def test_copytruncate_with_an_unread_tail_recovers_the_tail_from_the_copy(rot: Rot) -> None:
    p = tag()
    a = rot.emit(p, 0, 10)
    rot.assert_exactly(p, a)
    settle(rot.t)
    rot.t.signal("STOP")
    try:
        b = rot.emit(p, 10, 12)
        rot.copytruncate("1")
        c = rot.emit(p, 22, 8)
    finally:
        rot.t.signal("CONT")
    rot.assert_exactly(p, a + b + c)
    assert counters(rot.t)["rotation_gaps"] == 0


def test_rapid_successive_rotations_are_read_oldest_first_without_loss(rot: Rot) -> None:
    p = tag()
    expected = rot.emit(p, 0, 5)
    rot.assert_exactly(p, expected)
    settle(rot.t)
    rot.t.signal("STOP")
    try:
        for burst in range(1, 5):  # four rotations while the collector is not looking
            expected += rot.emit(p, burst * 6, 6)
            rot.rename_rotate()
        expected += rot.emit(p, 30, 6)
    finally:
        rot.t.signal("CONT")
    rot.assert_exactly(p, expected)
    assert counters(rot.t)["rotation_gaps"] == 0


def test_rotation_while_the_collector_is_down_recovers_from_the_rotated_file(rot: Rot) -> None:
    t, p = rot.t, tag()
    a = rot.emit(p, 0, 8)
    rot.assert_exactly(p, a)
    settle(t)
    t.signal("TERM")
    assert t.exit_code() == 0
    b = rot.emit(p, 8, 12)  # written while down, then rotated away before the restart
    rot.rename_rotate()
    c = rot.emit(p, 20, 6)
    t.start_collector()
    rot.assert_exactly(p, a + b + c)
    assert counters(t)["rotation_gaps"] == 0


def test_the_distributions_own_logrotate_with_content_loses_nothing_and_stays_readable(
    rot: Rot,
) -> None:
    """Real logrotate: ``create`` re-creates the log with the distribution's owner and mode."""
    t, p = rot.t, tag()
    a = rot.emit(p, 0, 20)
    rot.assert_exactly(p, a)
    settle(t)
    rot.real_logrotate()
    listing = str(t.sh("ls -l /var/log/nginx; getfacl -p /var/log/nginx/lab-combined.log 2>&1").stdout)  # fmt: skip
    observe(f"{t.distro}.after_logrotate", listing)
    b = rot.emit(p, 20, 20)  # must land in the NEW file (nginx reopened on USR1)
    assert log_size(t) > 0, "nginx did not reopen the log after logrotate"
    rot.assert_exactly(p, a + b)
    assert counters(t)["rotation_gaps"] == 0
    assert t.status()["source_problems"] == []


def test_two_real_logrotates_while_down_compress_the_unread_file_and_the_gap_is_reported(
    rot: Rot,
) -> None:
    """The one unrecoverable case: the file the collector was reading is compressed by the second
    rotation before it returns (``delaycompress`` protects only one rotation). Never silent."""
    t, p = rot.t, tag()
    a = rot.emit(p, 0, 6)
    rot.assert_exactly(p, a)
    settle(t)
    t.signal("TERM")
    assert t.exit_code() == 0
    lost = rot.emit(p, 6, 9)  # unread, in the file that the second rotation will compress
    rot.real_logrotate()
    kept = rot.emit(p, 15, 5)
    rot.real_logrotate()
    after = rot.emit(p, 20, 5)
    t.start_collector()
    reported = wait_until(lambda: counters(t).get("rotation_gaps", 0) >= 1, 30)
    evidence = f"{t.status().get('counters', {}).get('source_notices')} :: {t.run_log()[-600:]}"
    assert reported, f"the rotation gap was never reported: {evidence}"
    got = set(rot.stored(p))
    assert not got & set(lost), "lost lines must not be invented"
    assert set(after) <= got, "the current generation must be delivered"
    observe(f"{t.distro}.double_logrotate", {"kept_delivered": len(got & set(kept)), "kept": len(kept)})  # fmt: skip


# --- 2. failure and recovery (Ubuntu: the logic is distribution-independent) ------------------------


@pytest.fixture
def ctl(lab: Lab, nginx_ubuntu: WebTarget) -> Iterator[Rot]:
    start_fresh(lab, nginx_ubuntu)
    r = Rot(lab, nginx_ubuntu)
    r.emit(tag(), 0, 1)
    settle(nginx_ubuntu)
    yield r
    for container in (BACKEND, MONGO):  # never leave a fault behind for the next test
        lab.docker.call("unpause", container, check=False)
    lab.docker.call("network", "connect", NETWORK, MONGO, check=False)
    lab.docker.call("network", "connect", NETWORK, nginx_ubuntu.container, check=False)
    lab.docker.call("start", BACKEND, check=False)
    lab.wait_for(BACKEND, HEALTH)
    stop_collector(nginx_ubuntu)


def failures_recorded(t: WebTarget, scenario: str) -> int:
    assert wait_until(lambda: sum(counters(t).get("delivery_failures", {}).values()) >= 1, 40)
    c = counters(t)
    observe(f"web_failure.{scenario}", {"delivery_failures": c["delivery_failures"], "http": c["http_responses"], "state": t.status().get("state")})  # fmt: skip
    return sum(c["delivery_failures"].values())


def stalled(t: WebTarget) -> None:
    assert wait_until(lambda: t.status().get("state") in ("stalled", "backing_off"), 60), (
        f"the collector never noticed the outage: {t.status().get('state')}"
    )


def test_a_paused_backend_stalls_delivery_without_moving_the_checkpoint_then_recovers(
    lab: Lab, ctl: Rot
) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("pause", BACKEND)
    try:
        paths = ctl.emit(p, 0, 30)
        stalled(t)
        assert checkpoint_offset(t) == base  # nothing confirmed, nothing committed
        assert failures_recorded(t, "backend_paused") >= 1
        assert t.alive()
    finally:
        lab.docker.call("unpause", BACKEND)
    ctl.assert_exactly(p, paths)  # exactly once, though timed-out requests may have landed
    wait_delivered(t, at_least=1)
    assert checkpoint_offset(t) == log_size(t)


def test_a_stopped_backend_is_retried_until_it_returns(lab: Lab, ctl: Rot) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("stop", "-t", "5", BACKEND)
    try:
        paths = ctl.emit(p, 0, 25)
        stalled(t)
        assert checkpoint_offset(t) == base
        assert failures_recorded(t, "backend_stopped") >= 1
    finally:
        lab.docker.call("start", BACKEND)
        lab.wait_for(BACKEND, HEALTH)
    ctl.assert_exactly(p, paths)
    assert checkpoint_offset(t) == log_size(t)


def test_mongodb_unreachable_surfaces_as_a_retryable_server_error(lab: Lab, ctl: Rot) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("network", "disconnect", NETWORK, MONGO)  # data kept; only the route is cut
    try:
        paths = ctl.emit(p, 0, 25)
        stalled(t)
        assert checkpoint_offset(t) == base
        assert failures_recorded(t, "mongodb_cut") >= 1, counters(t)
    finally:
        lab.docker.call("network", "connect", NETWORK, MONGO)
    lab.wait_for(BACKEND, HEALTH)
    ctl.assert_exactly(p, paths, timeout=90)
    assert checkpoint_offset(t) == log_size(t)


def test_a_network_cut_on_the_web_host_is_survived(lab: Lab, ctl: Rot) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("network", "disconnect", NETWORK, t.container)
    try:
        paths = ctl.emit(p, 0, 25)  # nginx still serves and logs on its own loopback
        stalled(t)
        assert checkpoint_offset(t) == base
        failures_recorded(t, "web_host_network_cut")
    finally:
        lab.docker.call("network", "connect", NETWORK, t.container)
    ctl.assert_exactly(p, paths, timeout=90)
    assert checkpoint_offset(t) == log_size(t)
    assert t.alive()


def test_sigterm_during_an_outage_exits_cleanly_and_a_restart_delivers_exactly_once(
    lab: Lab, ctl: Rot
) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("pause", BACKEND)
    try:
        paths = ctl.emit(p, 0, 20)
        stalled(t)
        t.signal("TERM")
        assert t.exit_code(timeout=40) == 0, t.run_log()[-500:]
        assert checkpoint_offset(t) == base  # unconfirmed lines are not acknowledged
    finally:
        lab.docker.call("unpause", BACKEND)
    t.start_collector()
    ctl.assert_exactly(p, paths)
    assert checkpoint_offset(t) == log_size(t)


def test_sigkill_during_an_outage_then_restart_delivers_exactly_once(lab: Lab, ctl: Rot) -> None:
    t, p = ctl.t, tag()
    base = checkpoint_offset(t)
    lab.docker.call("pause", BACKEND)
    try:
        paths = ctl.emit(p, 0, 20)
        stalled(t)
        t.signal("KILL")
        assert t.exit_code() == 137
        assert checkpoint_offset(t) == base
    finally:
        lab.docker.call("unpause", BACKEND)
    t.start_collector()
    ctl.assert_exactly(p, paths)
    assert checkpoint_offset(t) == log_size(t)


def test_a_real_429_is_waited_out_and_sigkill_in_the_middle_of_delivery_loses_nothing(
    lab: Lab, ctl: Rot
) -> None:
    """600 events a minute per key: 700 requests are delivered in two waves, and the collector is
    killed between them (some events confirmed, the rest not). The restart must send exactly the
    rest: nothing lost, nothing stored twice, and the checkpoint is never ahead of the server."""
    t, p = ctl.t, tag()
    paths = ctl.emit(p, 0, 700)
    assert wait_until(lambda: counters(t).get("delivery_failures", {}).get("rate_limited", 0) >= 1, 90), ctl.summary()  # fmt: skip
    confirmed = ctl.stored(p)
    assert 0 < len(confirmed) < 700, f"expected a partial delivery, got {len(confirmed)}"
    assert checkpoint_offset(t) <= log_size(t)
    mid = checkpoint_offset(t)
    t.signal("KILL")
    assert t.exit_code() == 137
    assert checkpoint_offset(t) == mid  # a kill moves nothing
    observe("web_failure.rate_limit_kill", {"confirmed_before_kill": len(confirmed), "checkpoint": mid, "log_size": log_size(t)})  # fmt: skip
    t.start_collector()
    ctl.assert_exactly(p, paths, timeout=180)
    c = counters(t)
    assert c["events_rejected"] == 0
    wait_delivered(t, at_least=1)
    assert checkpoint_offset(t) == log_size(t)


def test_a_clean_429_wait_delivers_700_events_exactly(lab: Lab, ctl: Rot) -> None:
    t, p = ctl.t, tag()
    paths = ctl.emit(p, 0, 700)
    ctl.assert_exactly(p, paths, timeout=180)
    c = counters(t)
    observe("web_failure.rate_limit_700", {"delivery_failures": c["delivery_failures"], "http": c["http_responses"], "events_sent": c["events_sent"]})  # fmt: skip
    assert c["delivery_failures"].get("rate_limited", 0) >= 1, c["delivery_failures"]
    assert c["events_rejected"] == 0
    wait_delivered(t, at_least=1)
    assert checkpoint_offset(t) == log_size(t)


# --- TLS ---------------------------------------------------------------------------------------


def _decoy_ca(t: WebTarget) -> None:
    t.sh(
        "openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=decoy "
        "-keyout /tmp/decoy.key -out /tmp/decoy.pem >/dev/null 2>&1"
        " && cp /tmp/decoy.pem /etc/soc-collector/ca.pem && chmod 0644 /etc/soc-collector/ca.pem"
    )


@pytest.mark.parametrize(
    ("case", "url", "decoy"),
    [
        ("untrusted_ca", TLS_URL, True),
        ("wrong_name", "https://soccollab-tls:8445", False),
        ("expired", "https://soccollab-tls:8444", False),
        ("tls_to_plain_port", "https://soccollab-backend:8000", False),
    ],
)
def test_tls_verification_failures_never_deliver_and_never_advance_the_checkpoint(
    lab: Lab, nginx_ubuntu: WebTarget, case: str, url: str, decoy: bool
) -> None:
    t = nginx_ubuntu
    stop_collector(t)
    try:
        if decoy:
            _decoy_ca(t)
        key = lab.new_ingest_key(allowed_apps=["nginx"])
        t.configure_web(key, sources=[(ACCESS, "nginx_access")], from_start=False, url=url)
        t.wipe_collector_state()
        r = Rot(lab, t)
        t.start_collector_expect_failure()
        time.sleep(2)  # the collector is at the end of the log (from_start = false)
        p = tag()
        r.emit(p, 0, 6)
        code = t.exit_code(timeout=90)
        status = t.status()
        log = t.run_log()
        observe(f"web_tls.{case}", {"exit": code, "halt_reason": status.get("halt_reason"), "failures": status["counters"]["delivery_failures"]})  # fmt: skip
        assert code == 5, log[-600:]
        assert status["counters"]["events_sent"] == 0
        assert status["counters"]["delivery_failures"]
        assert r.stored(p) == []
        assert "http://" not in log
        assert key not in log
        assert checkpoint_offset(t) < log_size(t)  # unconfirmed lines were not acknowledged
    finally:
        t.install_lab_ca()


# --- 3. least privilege --------------------------------------------------------------------------


def _can_read(t: WebTarget, path: str) -> bool:
    out = t.sh(f"head -c1 {path} >/dev/null 2>&1 && echo yes || echo no", user="soc-collector")
    return str(out.stdout).strip() == "yes"


def test_log_permissions_as_shipped_and_after_a_real_logrotate(rot: Rot) -> None:
    """What the collector user can read, on a fresh install and after logrotate re-creates logs."""
    t = rot.t
    rot.emit(tag(), 0, 3)
    rows = {}
    for label in ("before", "after"):
        listing = str(t.sh("stat -c '%n %U:%G %a' /var/log/nginx /var/log/nginx/*.log*").stdout)
        rows[label] = listing.splitlines()
        for path in (ACCESS, ERROR, "/var/log/nginx/access.log"):
            assert _can_read(t, path), f"{label}: the collector user cannot read {path}"
        assert t.sh("ls /var/log/nginx >/dev/null 2>&1", user="soc-collector", check=False).returncode == 0  # fmt: skip
        if label == "before":
            rot.emit(tag(), 0, 3)
            rot.real_logrotate()
            rot.emit(tag(), 0, 3)  # the re-created ACCESS gets content
    observe(f"{t.distro}.log_permissions", rows)
    owner = {"ubuntu": "www-data:adm", "rocky": "nginx:root"}[t.distro]
    for label in ("before", "after"):
        for path in (ACCESS, ERROR, "/var/log/nginx/access.log"):
            row = next(r for r in rows[label] if r.startswith(f"{path} "))
            assert row == f"{path} {owner} 640", (
                label,
                row,
            )  # the distribution's own logrotate mode


def test_without_the_distribution_specific_grant_the_collector_reports_it_and_recovers(
    lab: Lab, rot: Rot
) -> None:
    """Rocky: no ACL, so logrotate's ``nginx:root 0640`` file is unreadable. Ubuntu: the collector
    user is not in ``adm``. Either way: reported, nothing skipped, and reading resumes once the
    grant is restored, with every request delivered exactly once."""
    t, p = rot.t, tag()
    first = rot.emit(p, 0, 6)
    rot.assert_exactly(p, first)
    settle(t)
    stop_collector(t)

    def revoke() -> None:
        if t.distro == "rocky":
            t.sh("setfacl -R -b /var/log/nginx; chmod 0640 /var/log/nginx/*.log")
        else:
            t.sh("gpasswd -d soc-collector adm")

    def grant() -> None:
        if t.distro == "rocky":
            t.sh("sh /opt/lab-web/grant-collector-read.sh soc-collector /var/log/nginx")
        else:
            t.sh("usermod -aG adm soc-collector")

    try:
        revoke()
        t.start_collector_expect_failure()
        code = t.exit_code(30)
        log = t.run_log()
        observe(f"{t.distro}.no_grant", {"exit": code, "log": log[-400:]})
        assert code != 0
        assert "no usable log source" in log, log[-500:]
        assert "Traceback" not in log
        second = rot.emit(p, 6, 6)  # still written by nginx while the collector cannot read
    finally:
        grant()
    t.start_collector()
    rot.assert_exactly(p, first + second)
    assert counters(t)["rotation_gaps"] == 0


def test_the_collector_runs_unprivileged_and_nothing_is_privileged(lab: Lab, rot: Rot) -> None:
    t = rot.t
    pid = t.collector_pid()
    assert pid is not None
    status = str(t.sh(f"grep -E '^(Uid|Gid|CapInh|CapPrm|CapEff|CapAmb|NoNewPrivs):' /proc/{pid}/status").stdout)  # fmt: skip
    fields = {ln.split(":")[0]: ln.split(":")[1].split() for ln in status.splitlines()}
    observe(f"{t.distro}.collector_process", fields)
    assert fields["Uid"][0] == "2000"
    assert fields["Gid"][0] != "0"
    for cap in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        assert int(fields[cap][0], 16) == 0, f"the collector holds capabilities ({cap})"
    info = lab.docker.json("inspect", t.container)[0]["HostConfig"]
    assert info["Privileged"] is False
    assert info["CapDrop"] == ["ALL"]
    assert {c.removeprefix("CAP_") for c in info["CapAdd"]} == set(WEB_CAPS[t.distro])
    assert "CAP_SYS_ADMIN" not in info["CapAdd"]
    assert not info.get("PortBindings")
    assert info["NetworkMode"] == NETWORK


PROBE = f"{PREFIX}webcapprobe"


def web_works(lab: Lab, distro: str, caps: tuple[str, ...]) -> bool:
    """True when an nginx container with exactly ``caps`` does the real work of a web host."""
    image = NGINX_UBUNTU_IMAGE if distro == "ubuntu" else NGINX_ROCKY_IMAGE
    lab.docker.call("rm", "-f", "-v", PROBE, check=False)
    try:
        lab.run(PROBE, image, caps=caps)
        lab.wait_for(PROBE, ["sh", "-c", f"test -s {PID} && ss -ltn | grep -q ':8080 '"], timeout=25)  # fmt: skip
        request = (
            "import socket;s=socket.create_connection(('127.0.0.1',8080),5);s.settimeout(5);"
            "s.sendall(b'GET /capprobe HTTP/1.1\\r\\nHost: lab.test\\r\\nConnection: close\\r\\n\\r\\n');"
            "print(s.recv(40).split(b' ')[1].decode())"
        )
        if (
            str(lab.exec(PROBE, ["python3", "-c", request], check=False, timeout=30).stdout).strip()
            != "404"
        ):
            return False
        workers = str(lab.exec(PROBE, ["sh", "-c", "ps -o user= -C nginx | sort -u"]).stdout)
        if not any(u in workers for u in ("www-data", "nginx")):
            return False
        # What logrotate does: re-create the logs with their owner, then have nginx reopen them.
        script = LOGROTATE_UBUNTU if distro == "ubuntu" else LOGROTATE_ROCKY
        done = lab.exec(PROBE, ["sh", "-c", f"{script} >/dev/null 2>&1; echo $?"], check=False)
        if str(done.stdout).strip() != "0":
            return False
        time.sleep(0.7)
        lab.exec(PROBE, ["python3", "-c", request], check=False, timeout=30)
        grown = lab.exec(PROBE, ["sh", "-c", "grep -c capprobe /var/log/nginx/lab-combined.log"], check=False)  # fmt: skip
        if str(grown.stdout).strip() != "1":
            return False
        out = lab.exec(PROBE, ["sh", "-c", "head -c1 /var/log/nginx/lab-combined.log >/dev/null && echo yes"], user="soc-collector", check=False)  # fmt: skip
        return str(out.stdout).strip() == "yes"
    except Exception as exc:
        print(f"[probe] {type(exc).__name__}: {str(exc)[:200]}")
        return False
    finally:
        lab.docker.call("rm", "-f", "-v", PROBE, check=False)


@pytest.mark.parametrize("distro", ["ubuntu", "rocky"])
def test_the_granted_capabilities_are_exactly_the_empirical_minimum(
    lab: Lab, distro: str, nginx_ubuntu: WebTarget
) -> None:
    stop_collector(nginx_ubuntu)  # the probe starts its own nginx on the same lab network
    assert web_works(lab, distro, WEB_CAPS[distro]), "the granted set must be sufficient"
    required = {
        cap
        for cap in WEB_CANDIDATE_CAPS
        if not web_works(lab, distro, tuple(c for c in WEB_CANDIDATE_CAPS if c != cap))
    }
    granted = WEB_CAPS[distro]
    observe(f"capabilities.web_{distro}", {"granted": list(granted), "required": sorted(required)})
    assert required == set(granted), f"required {sorted(required)} but granted {sorted(granted)}"


# --- 4. the distribution's stock log format ------------------------------------------------------


def test_the_stock_access_log_format_is_delivered_without_trusting_forwarded_for(
    lab: Lab, web: WebTarget
) -> None:
    """Rocky's stock ``main`` format ends in ``"$http_x_forwarded_for"``; Ubuntu's is ``combined``.
    Spoofed X-Forwarded-For values are in the log line and must appear nowhere in what is sent."""
    stop_collector(web)
    stock = "/var/log/nginx/access.log"
    spoof = "203.0.113.250"
    p = tag()
    key = lab.new_ingest_key(allowed_apps=["nginx"])
    template = STOCK_TEMPLATE[web.distro]
    templates = {stock: template} if template else None
    web.configure_web(key, sources=[(stock, "nginx_access")], from_start=False, templates=templates)
    web.wipe_collector_state()
    web.start_collector()
    tr = Traffic(CLIENT, {"4": web.ip()}, {"4": web.ip(CLIENT)})
    paths = [f"/{p}n{i:04d}" for i in range(6)]
    for path in paths:
        tr.get("stock", path, port=8083, headers={"X-Forwarded-For": f"{spoof}, 10.1.1.1"})
    tr.run(lab)
    assert [s.status for s in tr.sent] == [404] * 6
    line = next(x for x in web.log_lines(stock) if paths[0] in x)
    observe(f"{web.distro}.stock_line", line)
    if web.distro == "rocky":
        assert spoof in line  # genuinely in the real log line the collector reads
    r = Rot(lab, web)
    r.assert_exactly(p, paths)
    events = [e for e in lab.events(action="http_request") if str(e["metadata"].get("path", "")).startswith(f"/{p}n")]  # fmt: skip
    assert len(events) == 6
    assert {e["source_ip"] for e in events} == {web.ip(CLIENT)}  # the socket peer, never the header
    blob = json.dumps(events)
    assert spoof not in blob
    assert "10.1.1.1" not in blob
    for e in events:
        raw = lab.event_detail(e["id"]).get("raw") or ""
        assert spoof not in raw
        assert "10.1.1.1" not in raw
        assert raw  # raw is on in this lab config
        if web.distro == "rocky":
            assert raw.endswith('"[ignored]"'), raw
    assert counters(web)["parse_failures"] == {}
    stop_collector(web)
