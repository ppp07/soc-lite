"""One lab target host: users, the collector process, and genuine authentication activity.

Everything runs inside a ``soccollab-*`` container through the guarded Docker wrapper. Passwords
are throwaway values generated per run for throwaway accounts that exist only in the container;
they travel over stdin (never an argv) and are masked in any output the pty helper returns.
"""

import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from tests.lab.labkit.env import ATTACKER, NETWORK, TLS, Lab

STATE_DIR = "/var/lib/soc-collector"
CONFIG = "/etc/soc-collector/collector.toml"
KEY_FILE = "/etc/soc-collector/api.key"
CA_FILE = "/etc/soc-collector/ca.pem"
TLS_URL = "https://soccollab-tls:8443"

_LAUNCHER = f"""#!/bin/sh
cd {STATE_DIR}
export SSL_CERT_FILE={CA_FILE} PYTHONPATH=/opt/collector PYTHONUNBUFFERED=1
rm -f collector.exit
python3 -m soc_collector run --config {CONFIG} "$@" >>run.log 2>&1 &
pid=$!
echo $pid > collector.pid
wait $pid
echo $? > collector.exit
"""

SSH_OPTS = [
    "-o",
    "StrictHostKeyChecking=no",
    "-o",
    "UserKnownHostsFile=/dev/null",
    "-o",
    "PreferredAuthentications=password",
    "-o",
    "PubkeyAuthentication=no",
    "-o",
    "NumberOfPasswordPrompts=1",
    "-o",
    "ConnectTimeout=10",
    "-o",
    "LogLevel=ERROR",
]


@dataclass
class Account:
    name: str
    password: str


@dataclass
class Target:
    lab: Lab
    container: str
    distro: str  # "ubuntu" | "rocky"
    accounts: dict[str, Account] = field(default_factory=dict)

    # --- identity ------------------------------------------------------------------------------

    @property
    def logfile(self) -> str:
        return "/var/log/auth.log" if self.distro == "ubuntu" else "/var/log/secure"

    @property
    def host(self) -> str:
        return self.container

    def ip(self, container: str | None = None) -> str:
        fmt = f'{{{{(index .NetworkSettings.Networks "{NETWORK}").IPAddress}}}}'
        return self.lab.docker.out("inspect", "-f", fmt, container or self.container).strip()

    def ip6(self, container: str | None = None) -> str:
        fmt = f'{{{{(index .NetworkSettings.Networks "{NETWORK}").GlobalIPv6Address}}}}'
        return self.lab.docker.out("inspect", "-f", fmt, container or self.container).strip()

    def sh(self, script: str, *, user: str | None = None, check: bool = True, stdin: str | None = None) -> Any:  # fmt: skip
        return self.lab.exec(self.container, ["sh", "-c", script], user=user, check=check, stdin=stdin)  # fmt: skip

    def log_lines(self, path: str | None = None) -> list[str]:
        return str(self.sh(f"cat {path or self.logfile}").stdout).splitlines()

    # --- accounts ------------------------------------------------------------------------------

    def add_user(self, name: str, *, sudo: bool = False) -> Account:
        password = secrets.token_urlsafe(12)
        self.sh(f"useradd -m -s /bin/bash {name}")
        self.sh("chpasswd", stdin=f"{name}:{password}\n")
        if sudo:
            self.lab.put_file(
                self.container, f"/etc/sudoers.d/90-{name}", f"{name} ALL=(ALL) ALL\n", mode="0440"
            )
        account = Account(name, password)
        self.accounts[name] = account
        return account

    # --- real authentication activity ----------------------------------------------------------

    def pty(self, container: str, argv: list[str], script: list[tuple[str, str]], *,
            user: str | None = None, timeout: float = 40.0) -> dict[str, Any]:  # fmt: skip
        request = {"argv": argv, "script": [list(step) for step in script], "timeout": timeout}
        result = self.lab.exec(
            container,
            ["python3", "/opt/lab/ptyexpect.py"],
            user=user,
            stdin=json.dumps(request),
            timeout=timeout + 30,
        )
        reply: dict[str, Any] = json.loads(result.stdout)
        return reply

    def ssh(self, user: str, password: str | None, command: str = "true", *, source: str = ATTACKER, host: str | None = None, family: str = "4", extra: list[str] | None = None) -> dict[str, Any]:  # fmt: skip
        """A genuine password SSH login from ``source`` (the attacker container by default)."""
        script = [("[Pp]assword:", f"{password}\n")] if password is not None else []
        target = host or self.host
        return self.pty(
            source,
            ["ssh", f"-{family}", *SSH_OPTS, *(extra or []), f"{user}@{target}", command],
            script,
        )

    def ssh_key_setup(self, user: str) -> None:
        """Give the attacker a key and authorize it for ``user`` on the target."""
        self.lab.exec(ATTACKER, ["sh", "-c", "test -f /root/.ssh/lab_key || (mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/lab_key)"])  # fmt: skip
        pub = str(self.lab.exec(ATTACKER, ["cat", "/root/.ssh/lab_key.pub"]).stdout)
        self.sh(f"install -d -m 700 -o {user} -g {user} /home/{user}/.ssh")
        self.lab.put_file(self.container, f"/home/{user}/.ssh/authorized_keys", pub, mode="0600", owner=f"{user}:{user}")  # fmt: skip

    def ssh_key(self, user: str, command: str = "true") -> dict[str, Any]:
        return self.pty(
            ATTACKER,
            ["ssh", "-4", "-i", "/root/.ssh/lab_key", "-o", "StrictHostKeyChecking=no", "-o",
             "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", f"{user}@{self.host}", command],
            [],
        )  # fmt: skip

    def sudo(self, user: str, passwords: list[str], command: str) -> dict[str, Any]:
        """Real sudo on a pty. Each password is typed at its own prompt, in order."""
        script = [("[Pp]assword", f"{password}\n") for password in passwords]
        return self.pty(
            self.container, ["sudo", "-k", *command.split()], script, user=user, timeout=15
        )

    def su(self, from_user: str, to_user: str, password: str, command: str = "id") -> dict[str, Any]:  # fmt: skip
        return self.pty(self.container, ["su", "-", to_user, "-c", command], [("[Pp]assword:", f"{password}\n")], user=from_user)  # fmt: skip

    def ssh_penalties(self, enabled: bool) -> None:
        """OpenSSH >= 9.8 only: turn PerSourcePenalties (a default-on throttle) off or back on."""
        path = "/etc/ssh/sshd_config.d/20-lab-penalties.conf"
        if enabled:
            self.sh(f"rm -f {path}")
        else:
            self.lab.put_file(self.container, path, "PerSourcePenalties no\n")
        self.sh("kill -HUP $(cat /run/sshd.pid)")
        time.sleep(1.0)

    PAM_FILE = "/etc/pam.d/password-auth"  # what RHEL's sshd PAM service includes

    def enable_faillock(self, *, deny: int = 3, unlock_time: int = 300) -> None:
        """RHEL-family only: add the standard pam_faillock lines to password-auth (backed up)."""
        options = f"deny={deny} unlock_time={unlock_time}"
        awk = (
            "/^auth +sufficient +pam_unix.so/ && !done {"
            f' print "auth        required      pam_faillock.so preauth silent {options}";'
            " print;"
            f' print "auth        [default=die] pam_faillock.so authfail {options}";'
            " done=1; next }"
            "/^account +required +pam_unix.so/ && !acc {"
            ' print "account     required      pam_faillock.so"; acc=1 }'
            "{ print }"
        )
        self.sh(f"cp -a {self.PAM_FILE} {self.PAM_FILE}.lab-backup")
        self.sh(f"awk '{awk}' {self.PAM_FILE}.lab-backup > {self.PAM_FILE}")

    def disable_faillock(self) -> None:
        self.sh(f"mv -f {self.PAM_FILE}.lab-backup {self.PAM_FILE}; faillock --reset")

    def tcp_probe(self, payload: bytes = b"") -> None:
        """Connect to sshd and leave without authenticating (a real pre-auth disconnect)."""
        code = f"import socket,time;s=socket.create_connection(('{self.host}',22),5);s.recv(256);s.send({payload!r});time.sleep(0.3);s.close()"  # fmt: skip
        self.lab.exec(ATTACKER, ["python3", "-c", code])

    # --- the collector process -----------------------------------------------------------------

    def install_lab_ca(self) -> None:
        self.lab.docker.call("cp", f"{TLS}:/etc/lab-tls/ca.pem", str(self.lab.work / "lab-ca.pem"))
        self.lab.docker.call("cp", str(self.lab.work / "lab-ca.pem"), f"{self.container}:{CA_FILE}")
        self.sh(f"chown root:soc-collector {CA_FILE} && chmod 0644 {CA_FILE}")

    def configure_collector(self, api_key: str, *, url: str = TLS_URL, timezone: str = "UTC",
                            options: str = "",
        from_start: bool = True, sources: list[str] | None = None,
                            retry: str = "base_delay_seconds = 0.2\nmax_delay_seconds = 1\nmax_attempts = 4\n") -> None:  # fmt: skip
        paths = sources or [self.logfile]
        body = (
            f'[server]\nurl = "{url}"\napi_key_file = "{KEY_FILE}"\ntimeout_seconds = 5\n\n'
            f'[collector]\nstate_dir = "{STATE_DIR}"\nhost_ip = "{self.ip()}"\n\n'
            f"[options]\nflush_interval_seconds = 0.3\nfrom_start = {str(from_start).lower()}\ninclude_raw = true\n{options}\n"
            f"[retry]\n{retry}\n"
            + "".join(
                f'[[sources]]\npath = "{p}"\ntimestamp_timezone = "{timezone}"\n\n' for p in paths
            )
        )
        self.lab.put_file(self.container, CONFIG, body, mode="0640", owner="root:soc-collector")
        self.lab.put_file(self.container, KEY_FILE, api_key + "\n", mode="0600", owner="soc-collector:soc-collector")  # fmt: skip
        self.lab.put_file(self.container, "/opt/lab/run-collector.sh", _LAUNCHER, mode="0755")

    def collector_command(self, *args: str, check: bool = False) -> Any:
        """Run a one-shot collector subcommand (check-config, status) as the collector user."""
        return self.lab.exec(
            self.container,
            ["python3", "-m", "soc_collector", *args],
            user="soc-collector",
            env={"PYTHONPATH": "/opt/collector", "SSL_CERT_FILE": CA_FILE},
            check=check,
        )

    def start_collector(self, *args: str) -> None:
        self.lab.docker.call("exec", "-d", "-u", "soc-collector", self.container, "/opt/lab/run-collector.sh", *args)  # fmt: skip
        self.wait_status("running")

    def start_collector_expect_failure(self) -> None:
        """Start the collector when it is expected to exit during startup (no wait for running)."""
        self.lab.docker.call("exec", "-d", "-u", "soc-collector", self.container, "/opt/lab/run-collector.sh")  # fmt: skip

    def collector_pid(self) -> int | None:
        out = self.sh(
            f"cat {STATE_DIR}/collector.pid 2>/dev/null", user="soc-collector", check=False
        )
        text = str(out.stdout).strip()
        return int(text) if text.isdigit() else None

    def signal(self, sig: str) -> None:
        pid = self.collector_pid()
        assert pid is not None, "collector is not running"
        self.sh(f"kill -{sig} {pid}", user="soc-collector")

    def alive(self) -> bool:
        pid = self.collector_pid()
        return pid is not None and self.sh(f"kill -0 {pid}", user="soc-collector", check=False).returncode == 0  # fmt: skip

    def exit_code(self, timeout: float = 20.0) -> int:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            out = self.sh(f"cat {STATE_DIR}/collector.exit 2>/dev/null", user="soc-collector", check=False)  # fmt: skip
            text = str(out.stdout).strip()
            if text.lstrip("-").isdigit():
                return int(text)
            time.sleep(0.3)
        msg = "the collector did not exit in time"
        raise TimeoutError(msg)

    def status(self) -> dict[str, Any]:
        out = self.sh(f"cat {STATE_DIR}/delivery_status.json 2>/dev/null", user="soc-collector", check=False)  # fmt: skip
        try:
            document: dict[str, Any] = json.loads(str(out.stdout))
        except ValueError:
            return {}
        return document

    def wait_status(self, lifecycle: str, timeout: float = 30.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.status().get("process", {}).get("lifecycle") == lifecycle and self.alive():
                return
            time.sleep(0.4)
        msg = f"collector never reached lifecycle {lifecycle!r}: {self.run_log()[-500:]}"
        raise TimeoutError(msg)

    def run_log(self) -> str:
        out = self.sh(f"cat {STATE_DIR}/run.log 2>/dev/null", user="soc-collector", check=False)
        return str(out.stdout)

    def wipe_collector_state(self) -> None:
        self.sh(f"rm -rf {STATE_DIR}/* ", user="soc-collector", check=False)


def wait_until(predicate: Any, timeout: float = 30.0, interval: float = 0.5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())
