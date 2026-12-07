"""Offline GeoIP lookup (ADR-0017). Application-independent: knows nothing about events."""

from app.modules.geoip.resolver import (
    GeoLocation,
    GeoResolver,
    MmdbResolver,
    NullResolver,
    build_resolver,
    shared_resolver,
)

__all__ = [
    "GeoLocation",
    "GeoResolver",
    "MmdbResolver",
    "NullResolver",
    "build_resolver",
    "shared_resolver",
]
