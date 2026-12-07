"""The disposable collector lab: build, start, drive and tear down, all through the guarded CLI.

Topology (one private network, nothing published to the host, no Compose):

    soccollab-mongo   MongoDB 7, tmpfs storage, no host port
    soccollab-backend the real SOC-Lite backend image built from ./backend (unmodified)
    soccollab-tls     TLS terminator (lab CA, SAN soccollab-tls) in front of the backend
    soccollab-ubuntu  Ubuntu 24.04 target: sshd, sudo, su, PAM, rsyslog, /var/log/auth.log
    soccollab-rocky   Rocky Linux 9 target: sshd, sudo, su, PAM, rsyslog, /var/log/secure
    soccollab-attacker  Ubuntu client that opens real SSH sessions against the targets

The host never talks to the services directly: API calls run *inside* the backend container
(``api``), so no port has to be published and the Mac's network is not involved.
"""

import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tests.lab.labkit.dockerctl import LABEL, PREFIX, Docker

NETWORK = f"{PREFIX}net"
MONGO = f"{PREFIX}mongo"
BACKEND = f"{PREFIX}backend"
TLS = f"{PREFIX}tls"
UBUNTU = f"{PREFIX}ubuntu"
ROCKY = f"{PREFIX}rocky"
ROCKY8 = f"{PREFIX}rocky8"
ATTACKER = f"{PREFIX}attacker"
CLIENT = f"{PREFIX}client"  # a second, benign HTTP client with its own address (Day 13)
NGINX_UBUNTU = f"{PREFIX}nginx-ubuntu"
NGINX_ROCKY = f"{PREFIX}nginx-rocky"
NGINX_UBUNTU_IMAGE = f"{PREFIX}nginx-ubuntu24:lab"
NGINX_ROCKY_IMAGE = f"{PREFIX}nginx-rocky9:lab"
BACKEND_IMAGE = f"{PREFIX}backend:lab"
UBUNTU_IMAGE = f"{PREFIX}ubuntu24:lab"
ROCKY_IMAGE = f"{PREFIX}rocky9:lab"
ROCKY8_IMAGE = f"{PREFIX}rocky8:lab"
MONGO_IMAGE = "mongo:7"
API = "/api/v1"

# Every capability the probe is allowed to try removing. This is the search space, NOT what is
# granted: test_70_capabilities removes each one in turn and the lab grants only what that
# experiment shows is required (see TARGET_CAPS / MONGO_CAPS below, which the test pins).
CANDIDATE_CAPS = (
    "CHOWN",
    "DAC_OVERRIDE",
    "FOWNER",
    "SETUID",
    "SETGID",
    "KILL",
    "SYS_CHROOT",
    "AUDIT_WRITE",
    "NET_BIND_SERVICE",
    "DAC_READ_SEARCH",
)
_ROCKY_CAPS = ("CHOWN", "FOWNER", "SETUID", "SETGID", "SYS_CHROOT", "DAC_OVERRIDE", "AUDIT_WRITE")
_UBUNTU_CAPS = ("CHOWN", "FOWNER", "SETUID", "SETGID", "SYS_CHROOT", "KILL")
# Granted ONLY because this test harness runs helper commands as root (it writes into user-owned
# home directories and reads the syslog:adm 0640 log). Neither is something sshd, sudo, su,
# rsyslog or the collector does: the collector reads the log as an unprivileged user through
# group adm. Rocky already holds DAC_OVERRIDE for a real reason (see test_70).
HARNESS_ONLY_CAPS = {"ubuntu": ("DAC_OVERRIDE",), "rocky": (), "rocky8": ()}
PRODUCT_CAPS = {"ubuntu": _UBUNTU_CAPS, "rocky": _ROCKY_CAPS, "rocky8": _ROCKY_CAPS}
# Granted to the sshd/su/sudo targets, per distribution: the empirical minimum plus the
# harness-only extras above.
TARGET_CAPS = {d: (*PRODUCT_CAPS[d], *HARNESS_ONLY_CAPS[d]) for d in PRODUCT_CAPS}
MONGO_CAPS = ("CHOWN", "SETUID", "SETGID")
# The nginx web hosts (Day 13). The candidates are every capability nginx, logrotate or the log
# permissions could plausibly use; the capability test removes each in turn and keeps what breaks.
# Measured (Day 13, Stage 5): CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID on both distributions;
# KILL is not needed (logrotate and the lab signal nginx as root, the same user as its master).
# NET_BIND_SERVICE is not needed here because the lab listens on 8080: a real host on port 80/443
# needs it, or an unprivileged-port redirect. See docs/day13-nginx-lab.md.
WEB_CANDIDATE_CAPS = ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL",
                      "NET_BIND_SERVICE", "SYS_CHROOT", "DAC_READ_SEARCH")  # fmt: skip
WEB_CAPS: dict[str, tuple[str, ...]] = {
    "ubuntu": ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"),
    "rocky": ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID"),
}

_API_SCRIPT = r"""
import json, sys, urllib.request, urllib.error
req = json.load(sys.stdin)
data = json.dumps(req["json"]).encode() if req.get("json") is not None else None
headers = dict(req.get("headers", {}))
if data is not None:
    headers["Content-Type"] = "application/json"
r = urllib.request.Request(req["url"], data=data, method=req["method"], headers=headers)
try:
    with urllib.request.urlopen(r, timeout=20) as resp:
        status, body = resp.status, resp.read().decode()
except urllib.error.HTTPError as exc:
    status, body = exc.code, exc.read().decode()
print(json.dumps({"status": status, "body": body}))
"""


@dataclass
class ApiResult:
    status: int
    body: str

    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class Lab:
    docker: Docker
    repo: Path  # the soc-lite repository root
    work: Path  # scratch directory (the only allowed bind-mount source)
    admin_password: str = field(default_factory=lambda: secrets.token_urlsafe(18))
    jwt_secret: str = field(default_factory=lambda: secrets.token_urlsafe(48))
    _token: str | None = None

    # --- build and start -----------------------------------------------------------------------

    def build_images(self) -> None:
        d = self.docker
        d.call("build", "-q", "--label", LABEL, "-t", BACKEND_IMAGE, str(self.repo / "backend"))
        lab_dir = self.repo / "collector" / "lab"
        for dockerfile, tag in (("ubuntu24", UBUNTU_IMAGE), ("rocky9", ROCKY_IMAGE)):
            d.call(
                "build",
                "-q",
                "--label",
                LABEL,
                "-f",
                str(lab_dir / "images" / dockerfile / "Dockerfile"),
                "-t",
                tag,
                str(lab_dir),
            )

    def build_extra(self, dockerfile_dir: str, tag: str) -> None:
        """Build an optional target image (only when a test needs it)."""
        lab_dir = self.repo / "collector" / "lab"
        self.docker.call(
            "build", "-q", "--label", LABEL, "-f",
            str(lab_dir / "images" / dockerfile_dir / "Dockerfile"), "-t", tag, str(lab_dir),
        )  # fmt: skip

    def images_present(self) -> bool:
        have = set(self.docker.out("images", "--format", "{{.Repository}}:{{.Tag}}").split())
        return {BACKEND_IMAGE, UBUNTU_IMAGE, ROCKY_IMAGE} <= have

    def create_network(self, *, ipv6: bool = False) -> None:
        args = ["network", "create", "--label", LABEL]
        if ipv6:
            args += ["--ipv6", "--subnet", "fd00:50c:1ab::/64"]
        self.docker.call(*args, NETWORK)

    def run(
        self,
        name: str,
        image: str,
        *,
        env: dict[str, str] | None = None,
        caps: tuple[str, ...] = (),
        role: str | None = None,
        extra: tuple[str, ...] = (),
        command: tuple[str, ...] = (),
    ) -> None:
        args = [
            "run",
            "-d",
            "--init",
            "--name",
            name,
            "--hostname",
            name.removeprefix(PREFIX),
            "--label",
            LABEL,
            "--network",
            NETWORK,
            "--cap-drop=ALL",
        ]
        for cap in caps:
            args += ["--cap-add", cap]
        if role:
            args += ["-e", f"LAB_ROLE={role}"]
        for key, value in (env or {}).items():
            args += ["-e", f"{key}={value}"]
        args += [*extra, image, *command]
        self.docker.call(*args)

    def start_core(
        self, *, backend_env: dict[str, str] | None = None, backend_extra: tuple[str, ...] = ()
    ) -> None:
        """Mongo, the backend (with a first administrator) and the TLS terminator.

        ``backend_env`` and ``backend_extra`` (extra ``docker run`` flags, still checked by the
        guard) let the Day 19 demonstration mount a synthetic GeoIP database; both default to none.
        """
        self.run(
            MONGO,
            MONGO_IMAGE,
            extra=("--tmpfs", "/data/db", "--tmpfs", "/data/configdb"),
            caps=MONGO_CAPS,
        )
        self.wait_for(MONGO, ["mongosh", "--quiet", "--eval", "db.runCommand({ping:1}).ok"])
        self.run(
            BACKEND,
            BACKEND_IMAGE,
            env={
                "SOC_ENVIRONMENT": "development",
                "SOC_MONGODB_URI": f"mongodb://{MONGO}:27017",
                "SOC_MONGODB_DB": "soccollab",
                "SOC_JWT_SECRET": self.jwt_secret,
                "SOC_LOG_JSON": "true",
                "SOC_CORS_ALLOWED_ORIGINS": "http://localhost:5173",
                **(backend_env or {}),
            },
            extra=("--read-only", "--tmpfs", "/tmp", *backend_extra),  # noqa: S108 - in container
        )
        self.wait_for(BACKEND, ["python", "-c", _HEALTH])
        create = self.exec(
            BACKEND,
            ["python", "-m", "app.cli", "create-admin", "--username", "labadmin", "--email",
             "labadmin@example.com"],
            stdin=f"{self.admin_password}\n{self.admin_password}\n",
            check=False,
        )  # fmt: skip
        if create.returncode != 0:
            msg = f"create-admin failed: {create.stderr.strip()[-300:]}"
            raise RuntimeError(msg)
        self.run(TLS, UBUNTU_IMAGE, role="tls")
        self.wait_for(TLS, ["test", "-s", "/etc/lab-tls/server.pem"])
        self.wait_for(TLS, ["sh", "-c", "pgrep socat"])

    def start_target(self, distro: str) -> str:
        name, image = {
            "ubuntu": (UBUNTU, UBUNTU_IMAGE),
            "rocky": (ROCKY, ROCKY_IMAGE),
            "rocky8": (ROCKY8, ROCKY8_IMAGE),
        }[distro]
        self.run(name, image, role="target", caps=TARGET_CAPS[distro])
        logfile = "/var/log/auth.log" if distro == "ubuntu" else "/var/log/secure"
        self.wait_for(name, ["sh", "-c", f"test -f {logfile} || (logger -p authpriv.info boot; sleep 1; test -f {logfile})"])  # fmt: skip
        self.wait_for(name, ["sh", "-c", "ss -ltn | grep -q ':22 '"])
        self.install_collector(name)
        return name

    def start_web_target(self, distro: str) -> str:
        """A genuine nginx (the distribution's package) writing real log files. Day 13."""
        name, image, dockerfile = {
            "ubuntu": (NGINX_UBUNTU, NGINX_UBUNTU_IMAGE, "nginx-ubuntu24"),
            "rocky": (NGINX_ROCKY, NGINX_ROCKY_IMAGE, "nginx-rocky9"),
        }[distro]
        if image not in self.docker.out("images", "--format", "{{.Repository}}:{{.Tag}}").split():
            self.build_extra(dockerfile, image)
        # Provisional: what nginx needs to start as root and drop to its worker user, plus FOWNER
        # for the ACL grant on Rocky. Stage 5 derives the minimum by experiment.
        self.run(name, image, caps=WEB_CAPS[distro])
        self.wait_for(name, ["sh", "-c", "test -s /var/run/nginx.pid || test -s /run/nginx.pid"])
        self.wait_for(name, ["sh", "-c", "ss -ltn | grep -q ':8080 '"])
        self.install_collector(name)
        return name

    def start_client(self, name: str = CLIENT) -> None:
        self.run(name, UBUNTU_IMAGE, role="idle")

    def start_attacker(self) -> None:
        self.run(ATTACKER, UBUNTU_IMAGE, role="idle")

    # --- running things ------------------------------------------------------------------------

    def exec(
        self,
        container: str,
        argv: list[str],
        *,
        user: str | None = None,
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        check: bool = True,
        timeout: float | None = None,
    ) -> Any:
        args = ["exec"]
        if stdin is not None:
            args.append("-i")
        if user:
            args += ["-u", user]
        for key, value in (env or {}).items():
            args += ["-e", f"{key}={value}"]
        return self.docker.call(*args, container, *argv, stdin=stdin, check=check, timeout=timeout)

    def wait_for(self, container: str, argv: list[str], timeout: float = 90.0) -> None:
        deadline = time.monotonic() + timeout
        last = ""
        while time.monotonic() < deadline:
            result = self.docker.call("exec", container, *argv, check=False, timeout=30)
            if result.returncode == 0:
                return
            last = (result.stderr or result.stdout).strip()[-200:]
            time.sleep(0.5)
        msg = f"{container} did not become ready ({argv[0]}): {last}"
        raise TimeoutError(msg)

    def install_collector(self, container: str) -> None:
        """Copy the collector source (and only that) into the target; run as the system python."""
        src = self.repo / "collector" / "src" / "soc_collector"
        self.exec(container, ["mkdir", "-p", "/opt/collector", "/opt/lab"])
        self.docker.call("cp", str(src), f"{container}:/opt/collector/")
        self.docker.call("cp", str(self.repo / "collector" / "lab" / "images" / "common" / "ptyexpect.py"), f"{container}:/opt/lab/ptyexpect.py")  # fmt: skip
        self.exec(container, ["chmod", "-R", "a+rX", "/opt/collector"])

    def put_file(self, container: str, path: str, content: str, *, mode: str = "0644",
                 owner: str = "root:root") -> None:  # fmt: skip
        """Write a file inside a lab container through a scratch file on the host."""
        scratch = self.work / f"put-{secrets.token_hex(4)}"
        scratch.write_text(content)
        try:
            self.docker.call("cp", str(scratch), f"{container}:{path}")
        finally:
            scratch.unlink(missing_ok=True)
        self.exec(container, ["chown", owner, path])
        self.exec(container, ["chmod", mode, path])

    def fetch_file(self, container: str, path: str) -> str:
        return str(self.exec(container, ["cat", path]).stdout)

    # --- API (from inside the lab network) -------------------------------------------------------

    def api(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        admin: bool = True,
        headers: dict[str, str] | None = None,
        _retry: bool = False,
    ) -> ApiResult:
        hdrs = dict(headers or {})
        if admin:
            hdrs["Authorization"] = f"Bearer {self._admin_token()}"
        request = {
            "method": method,
            "url": f"http://127.0.0.1:8000{API}{path}",
            "json": body,
            "headers": hdrs,
        }
        result = self.exec(BACKEND, ["python", "-c", _API_SCRIPT], stdin=json.dumps(request))
        reply = json.loads(result.stdout)
        if int(reply["status"]) == 401 and admin and not _retry:  # the 15-minute token expired
            self._token = None
            return self.api(method, path, body=body, admin=admin, headers=headers, _retry=True)
        return ApiResult(int(reply["status"]), str(reply["body"]))

    def _admin_token(self) -> str:
        if self._token is None:
            reply = self.api(
                "POST",
                "/auth/login",
                body={"username": "labadmin", "password": self.admin_password},
                admin=False,
            )
            if reply.status != 200:
                msg = f"admin login failed: HTTP {reply.status}"
                raise RuntimeError(msg)
            self._token = str(reply.json()["access_token"])
        return self._token

    def new_ingest_key(self, *, allowed_apps: list[str] | None = None) -> str:
        """A key bound to a new source (``allowed_apps`` enforced by the real backend)."""
        name = f"lab-{secrets.token_hex(4)}"
        source = self.api(
            "POST",
            "/sources",
            body={
                "name": name,
                "allowed_apps": allowed_apps or ["sshd", "sudo", "su", "login", "systemd-logind"],
            },
        )
        if source.status != 201:
            msg = f"create source failed: HTTP {source.status} {source.body[:200]}"
            raise RuntimeError(msg)
        key = self.api("POST", f"/sources/{source.json()['id']}/keys", body={"name": "collector"})
        if key.status != 201:
            msg = f"create key failed: HTTP {key.status}"
            raise RuntimeError(msg)
        return str(key.json()["api_key"])

    def events(self, **filters: str) -> list[dict[str, Any]]:
        """Every stored event matching the filters (oldest first), via the real events API."""
        out: list[dict[str, Any]] = []
        cursor: str | None = None
        while True:
            params = {**filters, "sort": "timestamp", "limit": "200"}
            if cursor:
                params["cursor"] = cursor
            query = "&".join(f"{k}={v}" for k, v in params.items())
            reply = self.api("GET", f"/events?{query}")
            if reply.status != 200:
                msg = f"events API: HTTP {reply.status} {reply.body[:200]}"
                raise RuntimeError(msg)
            document = reply.json()
            out += document["items"]
            cursor = document.get("next_cursor")
            if not cursor:
                return out

    def event_detail(self, event_id: str) -> dict[str, Any]:
        """One event including ``raw`` (present only when the collector sent include_raw)."""
        reply = self.api("GET", f"/events/{event_id}")
        if reply.status != 200:
            msg = f"event detail: HTTP {reply.status}"
            raise RuntimeError(msg)
        detail: dict[str, Any] = reply.json()
        return detail

    # --- teardown ------------------------------------------------------------------------------

    def down(self) -> dict[str, list[str]]:
        """Remove every lab-labeled container, network and volume, each one verified as ours."""
        removed: dict[str, list[str]] = {"containers": [], "networks": [], "volumes": []}
        d = self.docker
        for name in d.lab_containers():
            if d.is_lab_owned("container", name):
                d.call("rm", "-f", "-v", name, check=False)
                removed["containers"].append(name)
        for name in d.lab_networks():
            if d.is_lab_owned("network", name):
                d.call("network", "rm", name, check=False)
                removed["networks"].append(name)
        for name in d.lab_volumes():
            if d.is_lab_owned("volume", name):
                d.call("volume", "rm", name, check=False)
                removed["volumes"].append(name)
        self._token = None
        return removed

    def remove_lab_images(self) -> list[str]:
        removed: list[str] = []
        for tag in (BACKEND_IMAGE, UBUNTU_IMAGE, ROCKY_IMAGE, ROCKY8_IMAGE):
            if self.docker.call("rmi", tag, check=False).returncode == 0:
                removed.append(tag)
        return removed


_HEALTH = "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=2)"
