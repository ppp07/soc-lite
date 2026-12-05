"""The lab's Docker guard: it must refuse anything that could touch a non-lab resource.

Pure logic, no Docker needed, so these run in the default suite.
"""

from pathlib import Path

import pytest

from tests.lab.labkit.dockerctl import LABEL, Docker, LabSafetyError, diff_snapshots

OK_RUN = [
    "run",
    "-d",
    "--init",
    "--name",
    "soccollab-t",
    "--label",
    LABEL,
    "--network",
    "soccollab-n",
]


def docker(tmp_path: Path) -> Docker:
    return Docker(allowed_bind_sources=[tmp_path])


@pytest.mark.parametrize(
    "args",
    [
        ["ps", "-a"],
        ["inspect", "soc-lite-backend-1"],
        ["images"],
        ["pull", "ubuntu:24.04"],
        ["network", "ls"],
        ["network", "create", "--label", LABEL, "soccollab-n"],
        ["volume", "create", "soccollab-v"],
        ["stop", "-t", "5", "soccollab-a"],
        ["kill", "-s", "KILL", "soccollab-a"],
        ["kill", "--signal=KILL", "soccollab-a"],
        ["rm", "-f", "soccollab-a", "soccollab-b"],
        ["exec", "-u", "root", "-e", "A=b", "soccollab-a", "ls"],
        ["cp", "/work/x", "soccollab-a:/x"],
        ["build", "-t", "soccollab-img:lab", "."],
        ["rmi", "soccollab-img:lab"],
        [*OK_RUN, "soccollab-img:lab"],
    ],
)
def test_lab_commands_are_allowed(tmp_path: Path, args: list[str]) -> None:
    docker(tmp_path).guard(args)


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["compose", "down", "-v"],
        ["system", "prune", "-af"],
        ["volume", "prune"],
        ["network", "prune"],
        ["image", "prune"],
        ["stop", "soc-lite-backend-1"],
        ["stop", "soccollab-a", "soc-lite-mongo"],
        ["kill", "-s", "KILL", "soc-lite-backend-1"],
        ["restart", "mongo"],
        ["rm", "-f", "soc-lite-mongo-1"],
        ["rm", "-f", "$(docker ps -aq)"],
        ["exec", "soc-lite-backend-1", "sh"],
        ["exec", "-u", "root", "db", "sh"],
        ["cp", "soc-lite-backend-1:/etc/passwd", "/work/x"],
        ["network", "rm", "soc-lite_default"],
        ["network", "create", "soccollab-n"],
        ["network", "create", "--label", "other=1", "soccollab-n"],
        ["network", "create", "--label", LABEL, "other-net"],
        ["network", "connect", "soc-lite_default", "soccollab-a"],
        ["volume", "rm", "soc-lite_mongo-data"],
        ["volume", "create", "mongo-data"],
        ["rmi", "mongo:7"],
        ["build", "."],
        ["build", "-t", "myimage", "."],
        ["tag", "soccollab-a", "ubuntu:24.04"],
        ["login"],
        ["commit", "soccollab-a", "x"],
    ],
)
def test_anything_that_could_touch_a_foreign_resource_is_refused(
    tmp_path: Path, args: list[str]
) -> None:
    with pytest.raises(LabSafetyError):
        docker(tmp_path).guard(args)


@pytest.mark.parametrize(
    "extra",
    [
        ["--privileged"],
        ["--pid=host"],
        ["--pid", "host"],
        ["--ipc=host"],
        ["--network=host"],
        ["-p", "8000:8000"],
        ["-p8000:8000"],
        ["--publish=8000:8000"],
        ["-P"],
        ["--cap-add=ALL"],
        ["--cap-add", "SYS_ADMIN"],
        ["--cap-add=NET_ADMIN"],
        ["--cap-add", "sys_ptrace"],
        ["--device=/dev/mem"],
        ["--security-opt", "seccomp=unconfined"],
        ["--volumes-from", "soc-lite-mongo-1"],
        ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
        ["--mount", "type=bind,src=/,dst=/h"],
        ["-v", "/etc:/h"],
        ["-v", "mongo-data:/data"],
        ["--network", "soc-lite_default"],
    ],
)
def test_run_refuses_dangerous_or_foreign_options(tmp_path: Path, extra: list[str]) -> None:
    with pytest.raises(LabSafetyError):
        docker(tmp_path).guard([*OK_RUN, *extra, "soccollab-img:lab"])


@pytest.mark.parametrize(
    "args",
    [
        ["run", "--name", "soccollab-t", "--network", "soccollab-n", "img"],  # no label
        ["run", "--name", "web", "--label", LABEL, "--network", "soccollab-n", "img"],  # name
        ["run", "--name", "soccollab-t", "--label", LABEL, "img"],  # no network
        ["run", "--label", LABEL, "--network", "soccollab-n", "img"],  # unnamed
    ],
)
def test_run_requires_name_label_and_a_lab_network(tmp_path: Path, args: list[str]) -> None:
    with pytest.raises(LabSafetyError):
        docker(tmp_path).guard(args)


def test_bind_mounts_are_limited_to_the_allow_list(tmp_path: Path) -> None:
    inside = tmp_path / "work"
    docker(tmp_path).guard([*OK_RUN, "-v", f"{inside}:/w:ro", "soccollab-img:lab"])
    with pytest.raises(LabSafetyError):
        docker(tmp_path).guard([*OK_RUN, "-v", f"{tmp_path.parent}:/w", "soccollab-img:lab"])


def test_diff_reports_only_changed_or_missing_foreign_resources() -> None:
    before = {"containers": {"a": "x"}, "networks": {"n": "1"}, "volumes": {}, "images": []}
    assert (
        diff_snapshots(
            before, {"containers": {"a": "x"}, "networks": {"n": "1"}, "volumes": {}, "images": []}
        )
        == []
    )
    changes = diff_snapshots(
        before, {"containers": {"a": "y"}, "networks": {}, "volumes": {}, "images": []}
    )
    assert len(changes) == 2
