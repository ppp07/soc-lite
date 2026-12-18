"""Rate-limit buckets: IPv4 unchanged, IPv6 per /64, mapped IPv4 folded, junk fails closed."""

from typing import Any

import pytest
from starlette.requests import Request

from app.common.ratelimit import RateLimiter, rate_limit_key
from app.core.config import Settings
from app.core.deps import get_rate_limit_key
from app.core.errors import TooManyRequestsError
from app.modules.auth.deps import enforce_login_rate_limit, enforce_refresh_rate_limit


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        # IPv4 keeps its own bucket, byte for byte.
        ("203.0.113.7", "203.0.113.7"),
        ("10.0.0.5", "10.0.0.5"),
        ("0.0.0.0", "0.0.0.0"),  # noqa: S104 - an address literal, not a bind
        ("255.255.255.255", "255.255.255.255"),
        # IPv6: any address inside a /64 maps to that /64.
        ("2001:db8:1:2::1", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:0:0:0:0", "2001:db8:1:2::/64"),
        ("2001:DB8:1:2::ABCD", "2001:db8:1:2::/64"),  # case does not matter
        ("2001:0db8:0001:0002:0000:0000:0000:0001", "2001:db8:1:2::/64"),  # long form
        ("::1", "::/64"),
        ("::", "::/64"),
        # A zone id is not part of the host's identity.
        ("fe80::1%eth0", "fe80::/64"),
        # IPv4-mapped IPv6 is the IPv4 host, in either spelling.
        ("::ffff:203.0.113.7", "203.0.113.7"),
        ("::ffff:cb00:7107", "203.0.113.7"),
        # Not an address: one fixed, shared bucket (fails closed, never free-form keys).
        ("unknown", "unknown"),
        ("", "unknown"),
        ("garbage", "unknown"),
        ("1.2.3", "unknown"),
        ("256.1.1.1", "unknown"),
        ("010.0.0.1", "unknown"),
        ("2001:db8::1/64", "unknown"),
        ("2001:db8::g", "unknown"),
        (" 203.0.113.7", "unknown"),
        ("203.0.113.7, 198.51.100.1", "unknown"),
        ("x" * 5000, "unknown"),
    ],
)
def test_rate_limit_key(address: str, expected: str) -> None:
    assert rate_limit_key(address) == expected


def test_the_64_boundary_is_exact() -> None:
    last = rate_limit_key("2001:db8:1:2:ffff:ffff:ffff:ffff")
    first_of_next = rate_limit_key("2001:db8:1:3::")
    before = rate_limit_key("2001:db8:1:1:ffff:ffff:ffff:ffff")
    assert len({last, first_of_next, before}) == 3
    assert rate_limit_key("2001:db8:1:2::") == last


def test_rotating_inside_a_64_does_not_escape_the_limit() -> None:
    limiter = RateLimiter(3, 60, clock=lambda: 0.0)
    hits = [limiter.check(rate_limit_key(f"2001:db8:1:2::{n:x}")) for n in range(1, 8)]
    assert hits[:3] == [None, None, None]
    assert all(h is not None for h in hits[3:])  # every later address is still the same bucket


def test_neighbouring_64s_and_ipv4_are_unaffected() -> None:
    limiter = RateLimiter(1, 60, clock=lambda: 0.0)
    assert limiter.check(rate_limit_key("2001:db8:1:2::1")) is None
    assert limiter.check(rate_limit_key("2001:db8:1:2::2")) is not None
    assert limiter.check(rate_limit_key("2001:db8:1:3::1")) is None  # other /64
    assert limiter.check(rate_limit_key("203.0.113.7")) is None  # IPv4 has its own
    assert limiter.check(rate_limit_key("203.0.113.8")) is None  # no IPv4 grouping at all
    assert limiter.check(rate_limit_key("203.0.113.7")) is not None


def test_mapped_ipv4_shares_the_ipv4_bucket() -> None:
    limiter = RateLimiter(1, 60, clock=lambda: 0.0)
    assert limiter.check(rate_limit_key("203.0.113.7")) is None
    assert limiter.check(rate_limit_key("::ffff:203.0.113.7")) is not None


def test_unparseable_values_cannot_create_unbounded_keys() -> None:
    limiter = RateLimiter(2, 60, clock=lambda: 0.0)
    for n in range(200):
        limiter.check(rate_limit_key(f"junk-{n}"))
    assert len(limiter._hits) == 1


def _request(peer: str | None, xff: str | None, proxies: str, limiter: RateLimiter) -> Request:
    class _State:
        settings = Settings(_env_file=None, trusted_proxies=proxies)  # type: ignore[arg-type]
        login_limiter = limiter
        refresh_limiter = limiter

    class _App:
        state = _State()

    scope: dict[str, Any] = {
        "type": "http",
        "headers": [(b"x-forwarded-for", xff.encode())] if xff is not None else [],
        "client": (peer, 1234) if peer is not None else None,
        "app": _App(),
    }
    return Request(scope)


def test_request_key_uses_the_validated_client_ip_not_the_raw_header() -> None:
    limiter = RateLimiter(5, 60, clock=lambda: 0.0)
    # Untrusted peer: a forged header must not pick the bucket.
    forged = _request("2001:db8:9:9::5", "198.51.100.7", "", limiter)
    assert get_rate_limit_key(forged) == "2001:db8:9:9::/64"
    # Trusted proxy: only the LAST entry counts, then it is grouped.
    via_proxy = _request("10.0.0.5", "1.1.1.1, 2001:db8:1:2::77", "10.0.0.0/8", limiter)
    assert get_rate_limit_key(via_proxy) == "2001:db8:1:2::/64"
    # No peer at all, or a malformed forwarded value: fixed or peer-based bucket, no error.
    assert get_rate_limit_key(_request(None, None, "", limiter)) == "unknown"
    malformed = _request("10.0.0.5", "not-an-ip", "10.0.0.0/8", limiter)
    assert get_rate_limit_key(malformed) == "10.0.0.5"


@pytest.mark.anyio
@pytest.mark.parametrize("dependency", [enforce_login_rate_limit, enforce_refresh_rate_limit])
async def test_login_and_refresh_dependencies_throttle_per_64(dependency: Any) -> None:
    limiter = RateLimiter(2, 60, clock=lambda: 0.0)
    for host in ("2001:db8:1:2::1", "2001:db8:1:2::2"):
        await dependency(_request(host, None, "", limiter))
    with pytest.raises(TooManyRequestsError):
        await dependency(_request("2001:db8:1:2:aaaa::3", None, "", limiter))
    await dependency(_request("2001:db8:1:3::1", None, "", limiter))  # a different /64 is fine
