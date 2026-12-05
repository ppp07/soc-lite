"""Numbered log lines through the real syslog path, rotation like logrotate, exact accounting.

Used by the rotation and failure scenarios. Every line carries a unique number in its user name, so
"which lines reached the real backend" can be answered exactly through the real events API.
"""

import time
from collections import Counter

from tests.lab.labkit.env import Lab
from tests.lab.labkit.target import Target, wait_until

LOG = "/var/log/auth.log"


class Rotator:
    """Writes numbered lines and rotates, mimicking logrotate, against a live target."""

    def __init__(self, lab: Lab, target: Target) -> None:
        self.lab = lab
        self.t = target

    def emit(self, prefix: str, first: int, count: int) -> list[str]:
        """Write ``count`` numbered failed-login lines through real syslog; return the user names."""
        users = [f"{prefix}n{n:04d}" for n in range(first, first + count)]
        script = "; ".join(
            f'logger -p authpriv.info -t sshd --id=4242 "Failed password for {u} from 198.51.100.7 port 4000 ssh2"'
            for u in users
        )
        self.t.sh(script)
        last = users[-1]
        assert wait_until(lambda: self.in_log(last), 15), "rsyslog did not write the lines"
        return users

    def in_log(self, user: str) -> bool:
        out = self.t.sh(f"grep -c 'Failed password for {user} ' {LOG}", check=False).stdout
        return bool(out.strip() == "1")

    def hup(self) -> None:
        self.t.sh("kill -HUP $(cat /run/rsyslogd.pid)")
        time.sleep(0.5)

    def rename_rotate(self, keep: int = 5) -> None:
        """The classic logrotate ``create`` rotation: shift .N, rename the log, HUP rsyslog."""
        steps = [
            f"[ ! -e {LOG}.{n} ] || mv {LOG}.{n} {LOG}.{n + 1}" for n in range(keep - 1, 0, -1)
        ]
        self.t.sh("; ".join([*steps, f"mv {LOG} {LOG}.1"]))
        self.hup()
        self.t.sh("logger -p authpriv.info -t lab-rotate recreate")  # forces the new file to exist
        assert wait_until(lambda: self.t.sh(f"test -f {LOG}", check=False).returncode == 0, 10)

    def copytruncate(self, name: str = "auth.log.1") -> None:
        """logrotate ``copytruncate``: copy the live file, then truncate it in place."""
        self.t.sh(f"cp {LOG} /var/log/{name} && : > {LOG}")

    def stored(self, prefix: str) -> list[str]:
        names = [
            str(e["metadata"].get("username"))
            for e in self.lab.events(action="ssh_login")
            if str(e["metadata"].get("username", "")).startswith(prefix)
        ]
        return sorted(names)

    def _collector_summary(self) -> str:
        """State, counters and log tail of the collector, for a failed exact-delivery assertion."""
        status = self.t.status()
        return (
            f"alive={self.t.alive()} state={status.get('state')} "
            f"halt={status.get('halt_reason')} gauges={status.get('gauges')} "
            f"counters={status.get('counters')} :: {self.t.run_log()[-800:]}"
        )

    def assert_exactly(self, prefix: str, expected: list[str], timeout: float = 45.0) -> None:
        ok = wait_until(lambda: self.stored(prefix) == sorted(expected), timeout, interval=1.0)
        got = Counter(self.stored(prefix))
        want = Counter(expected)
        assert ok, (
            f"missing={sorted((want - got).elements())[:10]} extra={sorted((got - want).elements())[:10]}"
            f"\ncollector: {self._collector_summary()}"
        )
        assert not [u for u, n in got.items() if n > 1], "a line was stored twice"
