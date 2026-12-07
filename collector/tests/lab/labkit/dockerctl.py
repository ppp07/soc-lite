"""A guarded wrapper around the ``docker`` CLI for the disposable collector lab.

Every call goes through :meth:`Docker.call`, which refuses (raising :class:`LabSafetyError`)
anything that could touch a resource that is not part of the lab: all mutating commands must name
only ``soccollab-*`` objects, containers must carry the lab label, privileged mode, host
networking, published ports and the Docker socket are forbidden, and bind mounts are limited to an
allow-list. Read-only inspection of other resources is allowed (the isolation snapshot needs it).

The lab never uses ``docker compose``: cleanup is per labeled object, never project-wide.
"""

import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PREFIX = "soccollab-"
LABEL_KEY = "com.soc-lite.lab"
# The lab is parameterised by ONE label value, chosen per run through the environment. Only the two
# known values are accepted, so a typo can never point the guard at another label. Day 12 is the
# default; Day 13 runs set SOC_LAB_LABEL_VALUE=collector-day13; the Day 19 demonstration sets
# SOC_LAB_LABEL_VALUE=day19. Every identification, snapshot and
# cleanup rule below applies to whichever value is active, exactly as before.
_KNOWN_LABEL_VALUES = ("collector-day12", "collector-day13", "day19")
LABEL_VALUE = os.environ.get("SOC_LAB_LABEL_VALUE", "collector-day12")
if LABEL_VALUE not in _KNOWN_LABEL_VALUES:
    _msg = f"SOC_LAB_LABEL_VALUE must be one of {_KNOWN_LABEL_VALUES}"
    raise RuntimeError(_msg)
LABEL = f"{LABEL_KEY}={LABEL_VALUE}"

_READ_ONLY = {
    "ps",
    "inspect",
    "logs",
    "images",
    "version",
    "info",
    "port",
    "top",
    "stats",
    "events",
}
_SINGLE_OPERAND_RO = {"ls", "inspect", "list"}
_CONTAINER_VERBS = {"stop", "restart", "kill", "pause", "unpause", "rm", "start", "cp", "wait"}
_FORBIDDEN_RUN_FLAGS = {
    "--privileged",
    "--pid=host",
    "--network=host",
    "--net=host",
    "--ipc=host",
    "--uts=host",
    "--userns=host",
    "--mount",
    "--device",
    "--volumes-from",
    "--security-opt",
    "-p",
    "--publish",
    "-P",
}


class LabSafetyError(RuntimeError):
    """The requested docker command could affect something outside the lab. Never retried."""


_FLAGS_WITH_VALUE = {"-s", "--signal", "-t", "--time", "-n", "--tail", "--since", "--until"}


def _operands(tokens: list[str]) -> list[str]:
    """Positional tokens: not flags and not the values of the flags that take one."""
    out: list[str] = []
    skip = False
    for token in tokens:
        if skip:
            skip = False
        elif token in _FLAGS_WITH_VALUE:
            skip = True
        elif not token.startswith("-"):
            out.append(token)
    return out


def _require_lab_name(name: str, what: str) -> None:
    if not name.startswith(PREFIX):
        msg = f"refusing to touch {what} {name!r}: it is not a {PREFIX}* lab resource"
        raise LabSafetyError(msg)


@dataclass
class Docker:
    allowed_bind_sources: list[Path] = field(default_factory=list)
    timeout: float = 600.0

    # --- the guard ---------------------------------------------------------------------------

    def guard(self, args: list[str]) -> None:
        if not args:
            msg = "empty docker command"
            raise LabSafetyError(msg)
        verb, rest = args[0], args[1:]
        if verb in ("compose", "system", "container", "swarm", "context", "login", "plugin"):
            if verb == "container" and rest[:1] in (["ls"], ["inspect"]):
                return
            msg = f"docker {verb} is not allowed in the lab"
            raise LabSafetyError(msg)
        if verb in _READ_ONLY:
            return
        if verb in ("network", "volume", "image"):
            self._guard_group(verb, rest)
        elif verb == "run":
            self._guard_run(rest)
        elif verb == "exec":
            self._guard_exec(rest)
        elif verb in _CONTAINER_VERBS:
            for name in _operands(rest):
                if verb == "cp" and (":" not in name):
                    continue  # the host side of a copy
                _require_lab_name(name.split(":", 1)[0], "container")
        elif verb == "build":
            self._guard_build(rest)
        elif verb == "tag":
            _require_lab_name(rest[-1], "image tag")
        elif verb == "rmi":
            for name in _operands(rest):
                _require_lab_name(name, "image")
        elif verb == "pull":
            return  # fetching a base image changes nothing that exists
        else:
            msg = f"docker {verb} is not allowed in the lab"
            raise LabSafetyError(msg)

    def _guard_group(self, group: str, rest: list[str]) -> None:
        sub = rest[0] if rest else ""
        if sub in _SINGLE_OPERAND_RO or sub in ("prune",):
            if sub == "prune":
                msg = f"docker {group} prune is not allowed (it is not label-scoped)"
                raise LabSafetyError(msg)
            return
        operands = _operands(rest[1:])
        if group == "network" and sub in ("create",):
            _require_lab_name(operands[-1], "network")
            if not self._has_lab_label(rest):
                msg = "lab networks must carry the lab label"
                raise LabSafetyError(msg)
            return
        if group == "volume" and sub == "create":
            _require_lab_name(operands[-1], "volume")
            return
        if sub in ("rm", "connect", "disconnect", "remove"):
            for name in operands:
                _require_lab_name(name, group)
            return
        msg = f"docker {group} {sub} is not allowed in the lab"
        raise LabSafetyError(msg)

    def _guard_run(self, rest: list[str]) -> None:
        for index, flag in enumerate(rest):
            if (
                flag in _FORBIDDEN_RUN_FLAGS
                or flag.startswith(("--publish=", "--mount=", "--device=", "--security-opt="))
                or (
                    flag in ("--pid", "--ipc", "--uts", "--userns")
                    and rest[index + 1 : index + 2] == ["host"]
                )
                or (flag.startswith("-p") and not flag.startswith("--") and len(flag) > 2 and True)
            ):
                msg = f"docker run {flag} is forbidden in the lab"
                raise LabSafetyError(msg)
            if flag in ("--pid", "--ipc", "--uts", "--userns") and rest[index + 1 : index + 2] == [
                "host"
            ]:
                msg = f"docker run {flag} host is forbidden in the lab"
                raise LabSafetyError(msg)
        joined = " ".join(rest)
        if "docker.sock" in joined:
            msg = "the Docker socket must never be mounted into a lab container"
            raise LabSafetyError(msg)
        name = self._value(rest, "--name")
        if name is None:
            msg = "lab containers must be named"
            raise LabSafetyError(msg)
        _require_lab_name(name, "container")
        if not self._has_lab_label(rest):
            msg = "lab containers must carry the lab label"
            raise LabSafetyError(msg)
        for net in self._values(rest, "--network"):
            _require_lab_name(net, "network")
        if "--network" not in rest and not any(t.startswith("--network=") for t in rest):
            msg = "lab containers must join an explicit lab network"
            raise LabSafetyError(msg)
        for mount in self._values(rest, "-v") + self._values(rest, "--volume"):
            source = mount.split(":", 1)[0]
            if source.startswith("/"):
                if not any(
                    Path(source) == p or p in Path(source).parents
                    for p in self.allowed_bind_sources
                ):
                    msg = f"bind mount of {source!r} is not on the lab allow-list"
                    raise LabSafetyError(msg)
            else:
                _require_lab_name(source, "volume")
        caps = self._values(rest, "--cap-add")
        if any(c.upper() in ("ALL", "SYS_ADMIN", "SYS_PTRACE", "NET_ADMIN") for c in caps):
            msg = f"capability {caps} is not allowed in the lab"
            raise LabSafetyError(msg)

    def _guard_exec(self, rest: list[str]) -> None:
        index = 0
        with_value = {"-u", "--user", "-e", "--env", "-w", "--workdir", "--env-file"}
        while index < len(rest):
            token = rest[index]
            if token in with_value:
                index += 2
                continue
            if token.startswith("-"):
                index += 1
                continue
            _require_lab_name(token, "container")
            return
        msg = "docker exec without a container"
        raise LabSafetyError(msg)

    def _guard_build(self, rest: list[str]) -> None:
        tags = self._values(rest, "-t") + self._values(rest, "--tag")
        if not tags:
            msg = "lab image builds must be tagged"
            raise LabSafetyError(msg)
        for tag in tags:
            _require_lab_name(tag, "image tag")

    @staticmethod
    def _has_lab_label(tokens: list[str]) -> bool:
        return LABEL in Docker._values(tokens, "--label") + Docker._values(tokens, "-l")

    @staticmethod
    def _values(tokens: list[str], flag: str) -> list[str]:
        out: list[str] = []
        for index, token in enumerate(tokens):
            if token == flag and index + 1 < len(tokens):
                out.append(tokens[index + 1])
            elif token.startswith(flag + "="):
                out.append(token.split("=", 1)[1])
        return out

    def _value(self, tokens: list[str], flag: str) -> str | None:
        values = self._values(tokens, flag)
        return values[0] if values else None

    # --- running -----------------------------------------------------------------------------

    def call(
        self,
        *args: str,
        check: bool = True,
        stdin: str | bytes | None = None,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        self.guard(list(args))
        data = stdin.encode() if isinstance(stdin, str) else stdin
        result = subprocess.run(  # noqa: S603 - every argument list passed the guard above
            ["docker", *args],  # noqa: S607 - the docker CLI from PATH, by design
            input=data,
            capture_output=True,
            timeout=timeout or self.timeout,
            check=False,
            env={**os.environ, "DOCKER_CLI_HINTS": "false"},
        )
        completed = subprocess.CompletedProcess(
            result.args, result.returncode, result.stdout.decode(errors="replace"),
            result.stderr.decode(errors="replace"),
        )  # fmt: skip
        if check and completed.returncode != 0:
            tail = completed.stderr.strip()[-600:]
            msg = f"docker {args[0]} failed ({completed.returncode}): {tail}"
            raise RuntimeError(msg)
        return completed

    def out(self, *args: str, **kw: Any) -> str:
        return self.call(*args, **kw).stdout

    def json(self, *args: str) -> Any:
        return json.loads(self.out(*args))

    # --- ownership checks (belt and braces before any removal) -----------------------------------

    def is_lab_owned(self, kind: str, name: str) -> bool:
        """True only when the object carries the lab label (checked on the real object)."""
        if not name.startswith(PREFIX):
            return False
        result = (
            self.call(kind, "inspect", name, check=False)
            if kind != "container"
            else self.call("inspect", name, check=False)
        )
        if result.returncode != 0:
            return False
        try:
            labels = (
                json.loads(result.stdout)[0].get("Labels")
                or json.loads(result.stdout)[0].get("Config", {}).get("Labels")
                or {}
            )
        except (ValueError, IndexError, KeyError):
            return False
        return bool(labels.get(LABEL_KEY) == LABEL_VALUE)

    # --- listing ---------------------------------------------------------------------------------

    def lab_containers(self) -> list[str]:
        out = self.out("ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}")
        return [n for n in out.split() if n.startswith(PREFIX)]

    def lab_networks(self) -> list[str]:
        out = self.out("network", "ls", "--filter", f"label={LABEL}", "--format", "{{.Name}}")
        return [n for n in out.split() if n.startswith(PREFIX)]

    def lab_volumes(self) -> list[str]:
        out = self.out("volume", "ls", "--filter", f"label={LABEL}", "--format", "{{.Name}}")
        return [n for n in out.split() if n.startswith(PREFIX)]

    def lab_named_anything(self) -> dict[str, list[str]]:
        """Everything whose *name* starts with the prefix, labeled or not (leftover detection)."""
        names = self.out("ps", "-a", "--format", "{{.Names}}").split()
        nets = self.out("network", "ls", "--format", "{{.Name}}").split()
        vols = self.out("volume", "ls", "--format", "{{.Name}}").split()
        return {
            "containers": [n for n in names if n.startswith(PREFIX)],
            "networks": [n for n in nets if n.startswith(PREFIX)],
            "volumes": [n for n in vols if n.startswith(PREFIX)],
        }

    # --- isolation snapshot ----------------------------------------------------------------------

    def snapshot_foreign(self) -> dict[str, Any]:
        """A fingerprint of every NON-lab container, network and volume (read-only)."""
        containers: dict[str, Any] = {}
        for name in self.out("ps", "-a", "--format", "{{.Names}}").split():
            if name.startswith(PREFIX):
                continue
            info = self.json("inspect", name)[0]
            state = info["State"]
            containers[name] = {
                "id": info["Id"],
                "image": info["Image"],
                "status": state["Status"],
                "started": state["StartedAt"],
                "finished": state["FinishedAt"],
                "restarts": info["RestartCount"],
                "networks": sorted(info["NetworkSettings"]["Networks"]),
                "mounts": sorted(m.get("Name") or m.get("Source", "") for m in info["Mounts"]),
            }
        networks: dict[str, str] = {}
        for line in self.out(
            "network", "ls", "--no-trunc", "--format", "{{.Name}} {{.ID}}"
        ).splitlines():
            name, ident = line.split()
            if not name.startswith(PREFIX):
                networks[name] = ident
        volumes: dict[str, str] = {}
        for name in self.out("volume", "ls", "--format", "{{.Name}}").split():
            if not name.startswith(PREFIX):
                volumes[name] = self.json("volume", "inspect", name)[0]["CreatedAt"]
        images = sorted(
            t
            for t in self.out("images", "--format", "{{.Repository}}:{{.Tag}}").split()
            if not t.startswith(PREFIX)
        )
        return {
            "containers": containers,
            "networks": networks,
            "volumes": volumes,
            "images": images,
        }


def diff_snapshots(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """Human-readable differences between two foreign snapshots (empty = untouched). Images only
    gain entries when the lab pulls a base image, which is reported as information, not damage."""
    problems: list[str] = []
    for kind in ("containers", "networks", "volumes"):
        for name in sorted(set(before[kind]) | set(after[kind])):
            if before[kind].get(name) != after[kind].get(name):
                problems.append(f"{kind[:-1]} {name!r} changed")
    removed = sorted(set(before["images"]) - set(after["images"]))
    problems += [f"image {name!r} disappeared" for name in removed]
    return problems
