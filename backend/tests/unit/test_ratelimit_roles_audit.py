from typing import Any

from app.common.ratelimit import RateLimiter
from app.modules.audit.service import sanitize_details
from app.modules.users.schemas import Role


class Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_rate_limiter_blocks_after_limit_and_recovers() -> None:
    clock = Clock()
    limiter = RateLimiter(3, 60, clock=clock)
    assert [limiter.check("a") for _ in range(3)] == [None, None, None]
    retry = limiter.check("a")
    assert retry is not None
    assert 1 <= retry <= 60
    assert limiter.check("b") is None  # independent keys
    clock.now = 61
    assert limiter.check("a") is None


def test_rate_limiter_cost_is_all_or_nothing() -> None:
    limiter = RateLimiter(10, 60, clock=Clock())
    assert limiter.check("a", cost=8) is None
    assert limiter.check("a", cost=3) is not None  # would exceed; nothing recorded
    assert limiter.check("a", cost=2) is None


def test_rate_limiter_evicts_idle_keys() -> None:
    clock = Clock()
    limiter = RateLimiter(1, 10, clock=clock)
    for i in range(10_005):
        limiter.check(f"k{i}")
    clock.now = 100
    limiter.check("fresh")
    assert len(limiter._hits) < 10_005


def test_role_hierarchy() -> None:
    assert Role.ADMIN.satisfies(Role.VIEWER)
    assert Role.ADMIN.satisfies(Role.ADMIN)
    assert Role.ANALYST.satisfies(Role.VIEWER)
    assert not Role.ANALYST.satisfies(Role.ADMIN)
    assert not Role.VIEWER.satisfies(Role.ANALYST)


def test_audit_details_drop_sensitive_keys_and_truncate() -> None:
    clean = sanitize_details(
        {
            "password": "x",
            "new_password": "x",
            "access_token": "t",
            "api_key": "k",
            "Authorization": "Bearer x",
            "password_hash": "h",
            "reason": "r" * 500,
            "role": "admin",
        }
    )
    assert set(clean) == {"reason", "role"}
    assert isinstance(clean["reason"], str)
    assert len(clean["reason"]) == 200


def test_audit_details_are_sanitized_at_every_nesting_level_on_write() -> None:
    clean: Any = sanitize_details(
        {
            "request": {"token": "t", "user": "alice", "nested": {"api_key": "k", "ok": "y" * 500}},
            "items": [{"password": "p", "name": "n"}, "z" * 500, 3],
            "ok": 1,
        }
    )
    assert clean["request"]["user"] == "alice"
    assert "token" not in clean["request"]
    assert "api_key" not in clean["request"]["nested"]
    assert len(clean["request"]["nested"]["ok"]) == 200
    assert clean["items"][0] == {"name": "n"}
    assert len(clean["items"][1]) == 200
    assert clean["items"][2] == 3
    assert clean["ok"] == 1


def test_audit_details_nesting_depth_is_bounded() -> None:
    deep: dict[str, Any] = {"leaf": "x"}
    for _ in range(20):
        deep = {"d": deep}
    node: Any = sanitize_details(deep)
    depth = 0
    while isinstance(node, dict) and "d" in node:
        node = node["d"]
        depth += 1
    assert depth <= 7  # bounded, and never a RecursionError
