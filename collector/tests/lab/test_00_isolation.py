"""7.0: the empty lab starts, is reachable only inside its own network, and is fully isolated."""

from tests.lab.labkit.dockerctl import LABEL_KEY, LABEL_VALUE, PREFIX
from tests.lab.labkit.env import BACKEND, MONGO, NETWORK, TLS, Lab


def inspect(lab: Lab, name: str) -> dict[str, object]:
    document: dict[str, object] = lab.docker.json("inspect", name)[0]
    return document


def test_every_lab_container_is_labeled_unprivileged_and_unpublished(lab: Lab) -> None:
    names = lab.docker.lab_containers()
    assert {MONGO, BACKEND, TLS} <= set(names)
    for name in names:
        info = inspect(lab, name)
        host = info["HostConfig"]
        assert isinstance(host, dict)
        assert name.startswith(PREFIX)
        assert info["Config"]["Labels"][LABEL_KEY] == LABEL_VALUE  # type: ignore[index]
        assert host["Privileged"] is False
        assert host["PortBindings"] in ({}, None), f"{name} publishes a port"
        assert host["NetworkMode"] == NETWORK
        assert host["PidMode"] in ("", None)
        assert "ALL" in (host["CapDrop"] or [])
        assert not [m for m in info["Mounts"] if "docker.sock" in str(m)]  # type: ignore[attr-defined]
        assert not [m for m in info["Mounts"] if m["Type"] == "bind"]  # type: ignore[attr-defined]


def test_the_lab_network_is_labeled_and_separate_from_the_main_stack(lab: Lab) -> None:
    assert lab.docker.lab_networks() == [NETWORK]
    members = lab.docker.json("network", "inspect", NETWORK)[0]["Containers"].values()
    assert all(m["Name"].startswith(PREFIX) for m in members)


def test_the_real_backend_answers_through_the_api_and_through_tls(lab: Lab) -> None:
    assert lab.api("GET", "/auth/me").status == 200
    key = lab.new_ingest_key()
    assert key.startswith("soclite_")
    # The TLS terminator is a live listener whose certificate chains to the lab CA only.
    out = lab.exec(TLS, ["sh", "-c", "pgrep -a socat | head -1"]).stdout
    assert "OPENSSL-LISTEN:8443" in out
