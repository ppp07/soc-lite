"""The minimum Linux capabilities the lab containers need, derived by experiment.

Every container starts with ``--cap-drop=ALL``. For each capability the lab grants, a probe
container is started WITHOUT that one capability and asked to do the real work (sshd accepts a
password login, sudo and su work, rsyslog writes the auth log). If the work fails, the capability
is required. The test fails if any granted capability turns out to be unnecessary, so the lab can
never quietly hold more privilege than it needs.
"""

import pytest

from tests.lab.labkit.dockerctl import PREFIX
from tests.lab.labkit.env import (
    ATTACKER,
    BACKEND,
    CANDIDATE_CAPS,
    HARNESS_ONLY_CAPS,
    MONGO_CAPS,
    MONGO_IMAGE,
    PRODUCT_CAPS,
    ROCKY_IMAGE,
    TARGET_CAPS,
    TLS,
    UBUNTU_IMAGE,
    Lab,
)
from tests.lab.labkit.target import Target
from tests.lab.scenario import observe

PROBE = f"{PREFIX}capprobe"
MONGO_CANDIDATES = (*MONGO_CAPS, "DAC_OVERRIDE", "FOWNER")


def _why(reason: str) -> bool:
    print(f"[probe] {reason}")
    return False


def target_works(lab: Lab, distro: str, image: str, caps: tuple[str, ...]) -> bool:
    """True when a target started with exactly ``caps`` can do real authentication work."""
    lab.docker.call("rm", "-f", "-v", PROBE, check=False)
    try:
        lab.run(PROBE, image, role="target", caps=caps)
        probe = Target(lab, PROBE, distro)
        lab.wait_for(PROBE, ["sh", "-c", "ss -ltn | grep -q ':22 '"], timeout=25)
        user = probe.add_user("probeuser", sudo=True)
        if probe.ssh(user.name, user.password, "id")["exit"] != 0:
            return _why("ssh login failed")
        if "uid=0" not in probe.sudo(user.name, [user.password], "id")["tail"]:
            return _why("sudo failed")
        other = probe.add_user("probeother")
        if "uid=" not in probe.su(user.name, other.name, other.password)["tail"]:
            return _why("su failed")
        # What logrotate does: HUP the real rsyslogd, which must then keep writing the log.
        lab.exec(PROBE, ["sh", "-c", "kill -HUP $(cat /run/rsyslogd.pid)"])
        lab.exec(PROBE, ["sh", "-c", "sleep 1; logger -p authpriv.info capprobe"])
        log = probe.logfile
        # Read the log the way the product does: the unprivileged collector user, through the
        # `adm` group, never as root (root would need DAC_OVERRIDE or DAC_READ_SEARCH, which
        # would make those two look interchangeable and individually removable).
        reader = "soc-collector" if distro == "ubuntu" else None
        out = lab.exec(
            PROBE,
            ["sh", "-c", f"sleep 1; grep -c 'Accepted password for probeuser' {log}"],
            user=reader,
            check=False,
        )
        if str(out.stdout).strip() != "1":
            detail = lab.exec(
                PROBE,
                ["sh", "-c", f"ls -l {log}; pgrep -a rsyslogd; tail -n 3 {log} 2>&1"],
                check=False,
            )
            return _why(
                f"auth log did not record the login after a HUP (count={out.stdout!r} "
                f"err={out.stderr!r} detail={detail.stdout!r})"
            )
        return True
    except Exception as exc:
        return _why(f"{type(exc).__name__}: {str(exc)[:300]}")
    finally:
        lab.docker.call("rm", "-f", "-v", PROBE, check=False)


def mongo_works(lab: Lab, caps: tuple[str, ...]) -> bool:
    lab.docker.call("rm", "-f", "-v", PROBE, check=False)
    try:
        lab.run(
            PROBE,
            MONGO_IMAGE,
            caps=caps,
            extra=("--tmpfs", "/data/db", "--tmpfs", "/data/configdb"),
        )
        lab.wait_for(
            PROBE, ["mongosh", "--quiet", "--eval", "db.runCommand({ping:1}).ok"], timeout=25
        )
        return True
    except Exception:
        return False
    finally:
        lab.docker.call("rm", "-f", "-v", PROBE, check=False)


@pytest.mark.parametrize(("distro", "image"), [("ubuntu", UBUNTU_IMAGE), ("rocky", ROCKY_IMAGE)])
def test_the_granted_capabilities_are_exactly_the_empirical_minimum(
    lab: Lab, distro: str, image: str
) -> None:
    granted = PRODUCT_CAPS[distro]
    assert target_works(lab, distro, image, granted), "the product set must be sufficient"
    required = {
        cap
        for cap in CANDIDATE_CAPS
        if not target_works(lab, distro, image, tuple(c for c in CANDIDATE_CAPS if c != cap))
    }
    observe(f"capabilities.{distro}", {"granted": list(granted), "required": sorted(required)})
    assert required == set(granted), f"required {sorted(required)} but granted {sorted(granted)}"


@pytest.mark.parametrize("distro", ["ubuntu", "rocky", "rocky8"])
def test_the_lab_grants_the_minimum_plus_only_the_documented_harness_extras(distro: str) -> None:
    assert set(TARGET_CAPS[distro]) == set(PRODUCT_CAPS[distro]) | set(HARNESS_ONLY_CAPS[distro])
    assert not set(HARNESS_ONLY_CAPS[distro]) & set(PRODUCT_CAPS[distro])


def test_the_mongodb_container_capabilities_are_the_minimum(lab: Lab) -> None:
    assert mongo_works(lab, MONGO_CAPS)
    required = {
        c
        for c in MONGO_CANDIDATES
        if not mongo_works(lab, tuple(x for x in MONGO_CANDIDATES if x != c))
    }
    observe("capabilities.mongo", {"granted": list(MONGO_CAPS), "required": sorted(required)})
    assert required == set(MONGO_CAPS), f"required {sorted(required)} but granted {MONGO_CAPS}"


def test_the_backend_the_attacker_and_the_tls_proxy_need_no_capabilities(lab: Lab) -> None:
    for name in (BACKEND, ATTACKER, TLS):
        info = lab.docker.json("inspect", name)[0]["HostConfig"]
        assert info["CapDrop"] == ["ALL"]
        assert not info["CapAdd"], f"{name} was granted {info['CapAdd']}"
