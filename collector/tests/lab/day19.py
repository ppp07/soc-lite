"""Day 19 operator CLI: a repeatable, disposable real-system demonstration of SOC-Lite.

    cd collector
    PYTHONPATH=src uv run --project ../backend python -m tests.lab.day19 up
    PYTHONPATH=src uv run --project ../backend python -m tests.lab.day19 run        # scenarios A-F
    PYTHONPATH=src uv run --project ../backend python -m tests.lab.day19 status
    PYTHONPATH=src uv run --project ../backend python -m tests.lab.day19 verify     # nothing else changed
    PYTHONPATH=src uv run --project ../backend python -m tests.lab.day19 down       # Day 19 resources only

It reuses the Day 12/13 collector lab (real sshd, sudo, PAM and rsyslog on Ubuntu 24.04, a real nginx,
the real collector, the real backend image, a private MongoDB) and runs it under its own label,
``com.soc-lite.lab=day19``. Differences from the pytest labs, all deliberate:

* the lab keeps running between commands (credentials live in ``.state/day19/state.json``, mode 0600);
* a frontend container is published on 127.0.0.1 only, so a browser can reach the UI. It is started
  by this module (the lab guard forbids published ports) with its own safety checks;
* the backend can be re-created with a read-only synthetic GeoIP database mounted (scenario D).

Nothing here touches a resource that is not named ``soccollab-*`` AND labelled ``day19``. It never
runs ``docker compose``, never deletes volumes that are not labelled ``day19`` and never mounts the
Docker socket. Secrets are generated per run, kept only in the state file and never printed.
"""

import argparse
import importlib.util
import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, NoReturn

os.environ["SOC_LAB_LABEL_VALUE"] = "day19"  # must precede the labkit import

from tests.lab.labctl import REPO, STATE
from tests.lab.labkit.dockerctl import LABEL, PREFIX, Docker, diff_snapshots
from tests.lab.labkit.env import (
    BACKEND,
    BACKEND_IMAGE,
    NETWORK,
    NGINX_UBUNTU,
    UBUNTU,
    UBUNTU_IMAGE,
    Lab,
)
from tests.lab.labkit.target import Target
from tests.lab.labkit.web import ACCESS, WebTarget

WORK = STATE / "day19"
STATE_FILE = WORK / "state.json"
FOREIGN_FILE = WORK / "foreign.json"
GEO_DIR = WORK / "geo"
FRONTEND_DIR = WORK / "frontend"
ATTACKER2 = f"{PREFIX}attacker2"
FRONTEND = f"{PREFIX}frontend"
FRONTEND_IMAGE = f"{PREFIX}frontend:lab"
UI_PORT = 19080
UI_URL = f"http://127.0.0.1:{UI_PORT}"
GEO_IN_CONTAINER = "/geo/geo.mmdb"
AUTH_APPS = ["sshd", "sudo", "su", "login", "systemd-logind"]


def die(message: str) -> NoReturn:
    print(f"day19: {message}", file=sys.stderr)
    raise SystemExit(1)


# --- state ---------------------------------------------------------------------------------------


def save_state(state: dict[str, Any]) -> None:
    """Write the state file with mode 0600 (it holds throwaway lab credentials)."""
    WORK.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(state, handle, indent=1)
    tmp.replace(STATE_FILE)


def load_state() -> dict[str, Any]:
    if not STATE_FILE.exists():
        die("no Day 19 lab is recorded: run `up` first")
    state: dict[str, Any] = json.loads(STATE_FILE.read_text())
    return state


def make_lab(state: dict[str, Any] | None = None) -> Lab:
    WORK.mkdir(parents=True, exist_ok=True)
    docker = Docker(allowed_bind_sources=[WORK])
    if state is None:
        return Lab(docker, REPO, WORK)
    return Lab(
        docker, REPO, WORK, admin_password=state["admin_password"], jwt_secret=state["jwt_secret"]
    )


# --- GeoIP database (synthetic) ----------------------------------------------------------------


def build_geo_db() -> Path:
    """Build the synthetic MMDB used by the backend tests. Invented places, no real data."""
    fixture = REPO / "backend" / "tests" / "geo_fixture.py"
    spec = importlib.util.spec_from_file_location("day19_geo_fixture", fixture)
    if spec is None or spec.loader is None:
        die(f"cannot load {fixture}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    GEO_DIR.mkdir(parents=True, exist_ok=True)
    return Path(module.build_test_db(GEO_DIR / "geo.mmdb"))


def start_backend(lab: Lab, *, geo: bool) -> None:
    """(Re)create ONLY the Day 19 backend container, with or without the synthetic GeoIP file."""
    d = lab.docker
    if BACKEND in d.lab_containers():
        d.call("rm", "-f", BACKEND)
    env: dict[str, str] = {
        "SOC_ENVIRONMENT": "development",
        "SOC_MONGODB_URI": f"mongodb://{PREFIX}mongo:27017",
        "SOC_MONGODB_DB": "soccollab",
        "SOC_JWT_SECRET": lab.jwt_secret,
        "SOC_LOG_JSON": "true",
        "SOC_CORS_ALLOWED_ORIGINS": UI_URL,
        "SOC_INCIDENT_CORRELATION_ENABLED": "false",  # the demo triggers correlation explicitly
    }
    extra: tuple[str, ...] = ("--read-only", "--tmpfs", "/tmp")  # noqa: S108 - inside the container
    if geo:
        build_geo_db()
        env["SOC_GEOIP_DB_PATH"] = GEO_IN_CONTAINER
        extra += ("-v", f"{GEO_DIR}:/geo:ro")
    lab.run(BACKEND, BACKEND_IMAGE, env=env, extra=extra)
    lab.wait_for(
        BACKEND,
        [
            "python",
            "-c",
            "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/health', timeout=2)",
        ],
    )


# --- frontend (published on loopback only) -----------------------------------------------------


def start_frontend(lab: Lab) -> None:
    """Run the real frontend image, reachable from this Mac on 127.0.0.1:19080 only.

    The lab guard forbids published ports, so this is a separate, explicitly checked command: the
    name and label are Day 19's, the network is the lab network, the publish address is loopback,
    nothing is privileged, the filesystem is read-only and every capability is dropped.
    """
    lab.docker.call("build", "-q", "--label", LABEL, "-t", FRONTEND_IMAGE, str(REPO / "frontend"))
    FRONTEND_DIR.mkdir(parents=True, exist_ok=True)
    conf = (REPO / "frontend" / "nginx" / "default.conf").read_text()
    # The lab backend is named soccollab-backend, not `backend`: point the proxy at it.
    conf = conf.replace("http://backend:8000", f"http://{BACKEND}:8000")
    (FRONTEND_DIR / "default.conf").write_text(conf)
    argv = [
        "docker", "run", "-d", "--name", FRONTEND, "--label", LABEL, "--network", NETWORK,
        "--publish", f"127.0.0.1:{UI_PORT}:8080", "--read-only", "--tmpfs", "/tmp",  # noqa: S108 - inside the container
        "--cap-drop=ALL", "--security-opt", "no-new-privileges",
        "-v", f"{FRONTEND_DIR / 'default.conf'}:/etc/nginx/conf.d/default.conf:ro",
        FRONTEND_IMAGE,
    ]  # fmt: skip
    assert argv[argv.index("--name") + 1].startswith(PREFIX)
    assert any(a == f"127.0.0.1:{UI_PORT}:8080" for a in argv), "publish address must be loopback"
    assert "--privileged" not in argv
    subprocess.run(argv, check=True, capture_output=True, text=True)  # noqa: S603
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        probe = subprocess.run(  # noqa: S603
            ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", f"{UI_URL}/health"],  # noqa: S607
            capture_output=True, text=True, check=False,
        )  # fmt: skip
        if probe.stdout.strip() == "200":
            return
        time.sleep(1)
    die("the frontend did not become healthy")


# --- up / status / verify / down ----------------------------------------------------------------


def make_source_key(lab: Lab, name: str, apps: list[str]) -> str:
    source = lab.api("POST", "/sources", body={"name": name, "allowed_apps": apps})
    if source.status != 201:
        die(f"create source {name}: HTTP {source.status} {source.body[:200]}")
    key = lab.api("POST", f"/sources/{source.json()['id']}/keys", body={"name": "collector"})
    if key.status != 201:
        die(f"create key for {name}: HTTP {key.status}")
    return str(key.json()["api_key"])


def create_user(lab: Lab, username: str, role: str) -> str:
    password = f"Demo-{secrets.token_urlsafe(18)}"
    reply = lab.api(
        "POST",
        "/users",
        body={
            "username": username,
            "email": f"{username}@example.com",
            "password": password,
            "role": role,
        },
    )
    if reply.status != 201:
        die(f"create user {username}: HTTP {reply.status} {reply.body[:200]}")
    return password


def cmd_up(_: argparse.Namespace) -> int:
    WORK.mkdir(parents=True, exist_ok=True)
    docker = Docker(allowed_bind_sources=[WORK])
    leftovers = docker.lab_named_anything()
    if any(leftovers.values()):
        die(f"refusing to start: lab resources already exist: {leftovers}")
    lab = make_lab()
    save_state(
        {"admin_password": lab.admin_password, "jwt_secret": lab.jwt_secret, "phase": "starting"}
    )
    FOREIGN_FILE.write_text(json.dumps(docker.snapshot_foreign(), indent=1, sort_keys=True))
    print("building images (cached layers are reused) ...")
    lab.build_images()
    lab.create_network()
    print("starting MongoDB (tmpfs), the real backend and the TLS terminator ...")
    lab.start_core(backend_env={"SOC_CORS_ALLOWED_ORIGINS": UI_URL})
    print("starting the Ubuntu SSH target, the nginx host and the client containers ...")
    lab.start_target("ubuntu")
    auth = Target(lab, UBUNTU, "ubuntu")
    auth.install_lab_ca()
    lab.start_client()
    lab.start_attacker()
    lab.run(ATTACKER2, UBUNTU_IMAGE, role="idle")
    lab.start_web_target("ubuntu")
    web = WebTarget(lab, NGINX_UBUNTU, "ubuntu")
    web.install_lab_ca()
    print("creating sources and API keys, then starting the real collectors ...")
    auth_key = make_source_key(lab, "day19-ubuntu-auth", AUTH_APPS)
    web_key = make_source_key(lab, "day19-nginx", ["nginx"])
    auth.configure_collector(auth_key, from_start=False)
    auth.start_collector()
    web.configure_web(web_key, from_start=False, sources=[(ACCESS, "nginx_access")])
    web.start_collector()
    del auth_key, web_key  # never kept, never printed
    users = {
        "demo-viewer": ("viewer", create_user(lab, "demo-viewer", "viewer")),
        "demo-analyst": ("analyst", create_user(lab, "demo-analyst", "analyst")),
        "demo-approver": ("admin", create_user(lab, "demo-approver", "admin")),
    }
    print("starting the frontend on 127.0.0.1 only ...")
    start_frontend(lab)
    state = load_state()
    state.update(
        phase="up",
        users={name: {"role": role, "password": pw} for name, (role, pw) in users.items()},
        started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    )
    save_state(state)
    print(f"Day 19 lab is up. UI: {UI_URL} (accounts and passwords are in the 0600 state file)")
    return 0


def cmd_status(_: argparse.Namespace) -> int:
    docker = Docker(allowed_bind_sources=[WORK])
    rows = docker.out(
        "ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}\t{{.Status}}\t{{.Ports}}"
    )
    print(rows or "no Day 19 containers")
    print("networks:", docker.lab_networks(), "volumes:", docker.lab_volumes())
    return 0


def cmd_verify(_: argparse.Namespace) -> int:
    docker = Docker(allowed_bind_sources=[WORK])
    if not FOREIGN_FILE.exists():
        die("no foreign snapshot recorded")
    changes = diff_snapshots(json.loads(FOREIGN_FILE.read_text()), docker.snapshot_foreign())
    print("\n".join(changes) if changes else "non-Day-19 Docker resources: unchanged")
    return 1 if changes else 0


def cmd_down(_: argparse.Namespace) -> int:
    state = json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else None
    lab = make_lab(state)
    print(json.dumps(lab.down(), indent=1))
    leftovers = lab.docker.lab_named_anything()
    print("leftovers:", json.dumps(leftovers))
    rc = 0 if not any(leftovers.values()) else 1
    if FOREIGN_FILE.exists():
        changes = diff_snapshots(
            json.loads(FOREIGN_FILE.read_text()), lab.docker.snapshot_foreign()
        )
        print("\n".join(changes) if changes else "non-Day-19 Docker resources: unchanged")
        rc = rc or (1 if changes else 0)
    STATE_FILE.unlink(missing_ok=True)  # the throwaway credentials go with the lab
    return rc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="day19")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, fn in (
        ("up", cmd_up),
        ("status", cmd_status),
        ("verify", cmd_verify),
        ("down", cmd_down),
    ):
        sub.add_parser(name).set_defaults(fn=fn)
    from tests.lab import day19_scenarios

    run = sub.add_parser("run", help="run scenarios A-F and write the evidence file")
    run.add_argument("--only", default="", help="comma-separated scenario letters, e.g. A,B")
    run.set_defaults(fn=day19_scenarios.cmd_run)
    args = parser.parse_args(argv)
    result: int = args.fn(args)
    return result


if __name__ == "__main__":
    sys.exit(main())
