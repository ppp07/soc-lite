"""7.3 Log rotation with the real rsyslog writing /var/log/auth.log on Ubuntu 24.04.

Every scenario writes uniquely numbered lines through the real syslog path (``logger`` into
rsyslog's socket, so rsyslog itself writes, reopens on HUP and recreates the file), rotates the
way logrotate does, and then counts exactly which numbered lines reached the real backend through
the real API. "Exactly" means no line missing and no line stored twice.
"""

import secrets
import time
from collections.abc import Iterator

import pytest

from tests.lab.labkit.env import Lab
from tests.lab.labkit.target import Target, wait_until
from tests.lab.rotator import LOG, Rotator
from tests.lab.scenario import wait_delivered


@pytest.fixture(scope="module")
def rot(lab: Lab, ubuntu: Target) -> Iterator[Rotator]:
    key = lab.new_ingest_key()
    ubuntu.configure_collector(key, from_start=False)
    ubuntu.wipe_collector_state()
    ubuntu.start_collector()
    yield Rotator(lab, ubuntu)
    if ubuntu.alive():
        ubuntu.signal("CONT")
        ubuntu.signal("TERM")
        ubuntu.exit_code()


def tag() -> str:
    return "r" + secrets.token_hex(3)


def notices(t: Target) -> dict[str, int]:
    found: dict[str, int] = t.status()["counters"]["source_notices"]
    return found


def settle(t: Target) -> None:
    """Wait until the collector has nothing pending (the state after catching up)."""
    time.sleep(1.5)
    wait_delivered(t, at_least=1)


def test_rename_and_create_while_caught_up_loses_and_duplicates_nothing(rot: Rotator) -> None:
    p = tag()
    first = rot.emit(p, 0, 20)
    rot.assert_exactly(p, first)
    settle(rot.t)
    rot.rename_rotate()
    second = rot.emit(p, 20, 20)
    rot.assert_exactly(p, first + second)
    assert rot.t.status()["counters"]["rotation_gaps"] == 0
    assert rot.t.status()["source_problems"] == []


def test_rename_rotation_with_an_unread_tail_drains_the_old_file_first(rot: Rotator) -> None:
    p = tag()
    a = rot.emit(p, 0, 10)
    rot.assert_exactly(p, a)
    rot.t.signal("STOP")  # the collector is not reading while the tail grows and rotation happens
    try:
        b = rot.emit(p, 10, 15)  # an unread tail in the file that is about to be rotated
        rot.rename_rotate()
        c = rot.emit(p, 25, 10)
    finally:
        rot.t.signal("CONT")
    rot.assert_exactly(p, a + b + c)
    assert rot.t.status()["counters"]["rotation_gaps"] == 0


def test_copytruncate_while_caught_up_loses_nothing(rot: Rotator) -> None:
    p = tag()
    a = rot.emit(p, 0, 20)
    rot.assert_exactly(p, a)
    settle(rot.t)
    rot.copytruncate("auth.log.1")
    b = rot.emit(p, 20, 20)
    rot.assert_exactly(p, a + b)
    assert rot.t.status()["counters"]["rotation_gaps"] == 0


def test_copytruncate_with_an_unread_tail_recovers_the_tail_from_the_copy(rot: Rotator) -> None:
    p = tag()
    a = rot.emit(p, 0, 10)
    rot.assert_exactly(p, a)
    settle(rot.t)
    rot.t.signal("STOP")
    try:
        b = rot.emit(p, 10, 12)  # unread when the file is copied and truncated
        rot.copytruncate("auth.log.2")
        c = rot.emit(p, 22, 8)
    finally:
        rot.t.signal("CONT")
    rot.assert_exactly(p, a + b + c)
    assert rot.t.status()["counters"]["rotation_gaps"] == 0


def test_rapid_successive_rotations_are_read_oldest_first_without_loss(rot: Rotator) -> None:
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
    assert rot.t.status()["counters"]["rotation_gaps"] == 0


def test_rotation_while_the_collector_is_down_recovers_from_the_rotated_file(
    lab: Lab, rot: Rotator
) -> None:
    t = rot.t
    p = tag()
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
    assert t.status()["counters"]["rotation_gaps"] == 0


@pytest.mark.parametrize("how", ["deleted", "compressed"])
def test_unrecoverable_rotation_is_reported_as_a_gap_not_hidden(rot: Rotator, how: str) -> None:
    """Retention removed (or compression hid) the rotated file before the collector read it."""
    t = rot.t
    p = tag()
    a = rot.emit(p, 0, 6)
    rot.assert_exactly(p, a)
    settle(t)
    t.signal("TERM")
    assert t.exit_code() == 0
    lost = rot.emit(p, 6, 9)
    rot.rename_rotate(keep=1)
    if how == "deleted":
        t.sh(f"rm -f {LOG}.1")
    else:
        t.sh(f"gzip -f {LOG}.1")
    after = rot.emit(p, 15, 5)
    t.start_collector()
    rot.assert_exactly(p, a + after)  # the new generation arrives; the lost lines are NOT invented
    reported = wait_until(lambda: t.status()["counters"]["rotation_gaps"] >= 1, 20)
    evidence = f"{t.status()['counters']['source_notices']} :: {t.run_log()[-700:]}"
    assert reported, f"rotation gap was never reported: {evidence}"
    assert notices(t).get("rotation_gap", 0) >= 1, evidence
    assert not [u for u in rot.stored(p) if u in lost]
