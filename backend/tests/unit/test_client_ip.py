from typing import Any

import pytest
from starlette.requests import Request

from app.core.config import Settings
from app.core.deps import get_client_ip


def make_request(peer: str, xff: str | None, proxies: str) -> Request:
    class _State:
        settings = Settings(_env_file=None, trusted_proxies=proxies)  # type: ignore[arg-type]

    class _App:
        state = _State()

    headers = [(b"x-forwarded-for", xff.encode())] if xff is not None else []
    scope: dict[str, Any] = {
        "type": "http",
        "headers": headers,
        "client": (peer, 1234),
        "app": _App(),
    }
    return Request(scope)


@pytest.mark.parametrize(
    ("peer", "xff", "proxies", "expected"),
    [
        ("10.0.0.5", "198.51.100.7", "", "10.0.0.5"),  # no trusted proxies: header ignored
        ("10.0.0.5", "198.51.100.7", "10.0.0.0/8", "198.51.100.7"),
        ("203.0.113.9", "198.51.100.7", "10.0.0.0/8", "203.0.113.9"),  # untrusted peer
        ("10.0.0.5", "1.1.1.1, 198.51.100.7", "10.0.0.0/8", "198.51.100.7"),  # forged left
        # Docker Desktop: the real client shows up as a private gateway address. Forged left
        # entries must NOT be used just because the last entry looks "trusted".
        ("10.0.0.5", "9.9.9.9, 192.168.65.1", "10.0.0.0/8,192.168.0.0/16", "192.168.65.1"),
        ("10.0.0.5", "9.9.9.9, 10.0.0.9", "10.0.0.0/8", "10.0.0.9"),  # single hop only
        ("10.0.0.5", "garbage", "10.0.0.0/8", "10.0.0.5"),
        ("10.0.0.5", None, "10.0.0.0/8", "10.0.0.5"),
        ("10.0.0.5", "2001:db8::1", "10.0.0.0/8", "2001:db8::1"),
    ],
)
def test_client_ip_resolution(peer: str, xff: str | None, proxies: str, expected: str) -> None:
    assert get_client_ip(make_request(peer, xff, proxies)) == expected
