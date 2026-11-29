"""Shared FastAPI dependencies."""

from ipaddress import ip_address

from fastapi import Request

from app.core.config import Settings


def get_app_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_client_ip(request: Request) -> str:
    """Best-effort client address for rate limiting and audit.

    ``X-Forwarded-For`` is honoured only when the direct peer is a configured trusted proxy,
    and then only the LAST entry, i.e. the one that proxy itself appended for the connection
    it received. Earlier entries are client-controlled and never used, even when they look
    like private/trusted addresses (a single trusted hop is assumed). If that entry is missing
    or malformed the peer address is used.
    """
    peer = request.client.host if request.client else "unknown"
    settings: Settings = request.app.state.settings
    if not settings.trusted_proxies:
        return peer
    try:
        peer_ip = ip_address(peer)
    except ValueError:
        return peer
    if not any(peer_ip in net for net in settings.trusted_proxies):
        return peer
    forwarded = [part.strip() for part in request.headers.get("x-forwarded-for", "").split(",")]
    entries = [part for part in forwarded if part]
    if not entries:
        return peer
    try:
        return str(ip_address(entries[-1]))
    except ValueError:
        return peer
