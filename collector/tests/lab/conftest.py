"""Fixtures for the Docker lab. Lab tests are opt-in: ``pytest -m lab tests/lab``.

The session fixture runs the isolation preflight, builds or reuses the lab images, starts the lab,
and on the way out removes only lab-labeled resources and proves that every non-lab container,
network and volume is exactly as it was before.
"""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest

from tests.lab.labctl import REPO, SNAPSHOT, STATE
from tests.lab.labkit.dockerctl import Docker, diff_snapshots
from tests.lab.labkit.env import (
    CLIENT,
    NGINX_ROCKY,
    NGINX_UBUNTU,
    ROCKY,
    ROCKY8,
    ROCKY8_IMAGE,
    UBUNTU,
    Lab,
)
from tests.lab.labkit.target import Target
from tests.lab.labkit.web import WebTarget


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    lab_dir = Path(__file__).parent
    opted_in = "lab" in (config.option.markexpr or "")
    for item in items:
        if lab_dir in Path(str(item.path)).parents:
            item.add_marker(pytest.mark.lab)
            if not opted_in:
                item.add_marker(pytest.mark.skip(reason="lab test: run with `pytest -m lab`"))


@pytest.fixture(scope="session")
def lab() -> Iterator[Lab]:
    STATE.mkdir(exist_ok=True)
    docker = Docker(allowed_bind_sources=[STATE])
    environment = Lab(docker, REPO, STATE)
    leftovers = docker.lab_named_anything()
    if any(leftovers.values()):
        pytest.fail(f"refusing to start: lab resources already exist: {leftovers}")
    before = docker.snapshot_foreign()
    SNAPSHOT.write_text(json.dumps(before, indent=1, sort_keys=True))
    try:
        if not environment.images_present():
            environment.build_images()
        environment.create_network(ipv6=True)
        environment.start_core()
        environment.start_attacker()
        yield environment
    finally:
        environment.down()
        after = docker.snapshot_foreign()
        problems = diff_snapshots(before, after)
        leftovers = docker.lab_named_anything()
        assert not any(leftovers.values()), f"lab cleanup left resources behind: {leftovers}"
        assert not problems, f"NON-LAB RESOURCES CHANGED: {problems}"


def _target(lab: Lab, distro: str) -> Target:
    name = {"ubuntu": UBUNTU, "rocky": ROCKY, "rocky8": ROCKY8}[distro]
    if (
        distro == "rocky8"
        and ROCKY8_IMAGE
        not in lab.docker.out("images", "--format", "{{.Repository}}:{{.Tag}}").split()
    ):
        lab.build_extra("rocky8", ROCKY8_IMAGE)
    lab.start_target(distro)
    target = Target(lab, name, distro)
    target.install_lab_ca()
    return target


@pytest.fixture(scope="session")
def ubuntu(lab: Lab) -> Target:
    return _target(lab, "ubuntu")


@pytest.fixture(scope="session")
def rocky(lab: Lab) -> Target:
    return _target(lab, "rocky")


@pytest.fixture(scope="session")
def rocky8(lab: Lab) -> Target:
    return _target(lab, "rocky8")


def _web_target(lab: Lab, distro: str) -> WebTarget:
    lab.start_web_target(distro)
    target = WebTarget(lab, NGINX_UBUNTU if distro == "ubuntu" else NGINX_ROCKY, distro)
    target.install_lab_ca()
    return target


@pytest.fixture(scope="session")
def web_client(lab: Lab) -> str:
    """The benign HTTP client container (its own address, distinct from the attacker's)."""
    lab.start_client()
    return CLIENT


@pytest.fixture(scope="session")
def nginx_ubuntu(lab: Lab, web_client: str) -> WebTarget:
    _ = web_client
    return _web_target(lab, "ubuntu")


@pytest.fixture(scope="session")
def nginx_rocky(lab: Lab, web_client: str) -> WebTarget:
    _ = web_client
    return _web_target(lab, "rocky")
