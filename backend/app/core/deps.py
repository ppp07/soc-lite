"""Shared FastAPI dependencies."""

from ipaddress import ip_address

from fastapi import Request

from app.core.config import Settings


def get_app_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_client_ip(request: Request) -> str:
    """Best-effort client address for rate limiting and audit.

    ``X-Forwarded-For`` is honoured only when the direct peer is a configured trusted proxy;
    the address is then the right-most entry that is not itself a trusted proxy, so entries a
    client forges on the left are ignored.
    """
    peer = request.client.host if request.client else "unknown"
    settings: Settings = request.app.state.settings
    if not settings.trusted_proxies:
        return peer

    def trusted(address: str) -> bool:
        try:
            ip = ip_address(address)
        except ValueError:
            return False
        return any(ip in net for net in settings.trusted_proxies)

    if not trusted(peer):
        return peer
    forwarded = [part.strip() for part in request.headers.get("x-forwarded-for", "").split(",")]
    for candidate in reversed([f for f in forwarded if f]):
        if not trusted(candidate):
            try:
                return str(ip_address(candidate))
            except ValueError:
                return peer  # malformed header from a trusted hop: fall back to the peer
    return peer
