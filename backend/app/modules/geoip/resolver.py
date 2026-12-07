"""GeoIP resolvers backed by a local MaxMind-format (MMDB) database file.

Why a local file: source IPs are users' and attackers' addresses. They are never sent to a
lookup service (privacy, and ADR-0003: no outbound calls from the detection path). The operator
supplies the database; nothing is bundled or downloaded here, so licensing (GeoLite2 EULA,
DB-IP Lite CC BY 4.0, or a commercial database) stays the operator's decision.

Both GeoLite2-City / DB-IP-City-Lite share the MaxMind schema read below. A country-only
database also works: such records have no coordinates, so travel-based rules ignore them.

Accuracy is limited: a database maps an address *block* to a best-guess place. It can be stale,
wrong at city level, and says nothing about VPNs, proxies, mobile carriers or CGNAT.
"""

import math
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path
from typing import Any, Protocol

import maxminddb
import structlog

_logger = structlog.get_logger(__name__)

MAX_NAME = 64


@dataclass(frozen=True, slots=True)
class GeoLocation:
    country_code: str  # ISO 3166-1 alpha-2, upper case
    country: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    accuracy_radius_km: int | None = None  # as reported by the database; None when absent

    @property
    def has_coordinates(self) -> bool:
        return self.latitude is not None and self.longitude is not None


class GeoResolver(Protocol):
    """Anything that maps a public IP literal to a location. Must never raise."""

    @property
    def available(self) -> bool: ...

    @property
    def build_date(self) -> str | None:
        """ISO date the database was built (staleness is visible in alert evidence)."""

    def lookup(self, ip: str) -> GeoLocation | None:
        """None for private, reserved, invalid, unknown or unresolvable addresses."""


class NullResolver:
    """No database configured: every lookup is 'unknown'. Geo rules report themselves skipped."""

    available = False
    build_date = None

    def lookup(self, ip: str) -> GeoLocation | None:
        return None


def _text(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = "".join(c for c in value if c.isprintable()).strip()[:MAX_NAME]
    return cleaned or None


def _name(node: object) -> str | None:
    if isinstance(node, dict):
        names = node.get("names")
        if isinstance(names, dict):
            return _text(names.get("en"))
    return None


def _coordinate(value: object, bound: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = float(value)
    return number if math.isfinite(number) and -bound <= number <= bound else None


def parse_record(record: object) -> GeoLocation | None:
    """A MaxMind-schema record to a location; None when it carries no usable country."""
    if not isinstance(record, dict):
        return None
    country = record.get("country")
    if not isinstance(country, dict):
        # registered_country / represented_country say where an address block is registered,
        # not where the user is, so they are deliberately not used as a fallback.
        return None
    code = country.get("iso_code")
    if not isinstance(code, str) or len(code) != 2 or not code.isascii() or not code.isalpha():
        return None
    location = record.get("location")
    loc: dict[str, Any] = location if isinstance(location, dict) else {}
    lat = _coordinate(loc.get("latitude"), 90.0)
    lon = _coordinate(loc.get("longitude"), 180.0)
    if lat is None or lon is None:
        lat = lon = None
    radius = loc.get("accuracy_radius")
    city = record.get("city")
    return GeoLocation(
        country_code=code.upper(),
        country=_name(country),
        city=_name(city),
        latitude=lat,
        longitude=lon,
        accuracy_radius_km=(
            radius
            if isinstance(radius, int) and not isinstance(radius, bool) and radius >= 0
            else None
        ),
    )


class MmdbResolver:
    """Reads one MMDB file (memory-mapped, read-only). Lookups are in-process and cheap."""

    def __init__(self, path: Path) -> None:
        self._reader = maxminddb.open_database(str(path), maxminddb.MODE_AUTO)
        epoch = self._reader.metadata().build_epoch
        self._build_date = datetime.fromtimestamp(epoch, UTC).date().isoformat()
        self._cache: dict[str, GeoLocation | None] = {}

    available = True

    @property
    def build_date(self) -> str | None:
        return self._build_date

    def lookup(self, ip: str) -> GeoLocation | None:
        if ip in self._cache:
            return self._cache[ip]
        result = self._lookup(ip)
        if len(self._cache) >= 100_000:  # bounded: attacker-chosen addresses must not grow it
            self._cache.clear()
        self._cache[ip] = result
        return result

    def _lookup(self, ip: str) -> GeoLocation | None:
        try:
            address = ip_address(ip)
            if not address.is_global:  # private, loopback, link-local, reserved, documentation
                return None
            return parse_record(self._reader.get(str(address)))
        except (ValueError, TypeError, maxminddb.InvalidDatabaseError):
            return None

    def close(self) -> None:
        self._reader.close()


def build_resolver(path: Path | None) -> GeoResolver:
    """The resolver for a configured database path; a missing or corrupt file degrades to
    NullResolver with a logged error (detection keeps running; geo rules report themselves
    skipped) rather than stopping the application."""
    if path is None:
        return NullResolver()
    try:
        resolver = MmdbResolver(path)
    except (OSError, ValueError, maxminddb.InvalidDatabaseError):
        _logger.error("geoip.database_unusable", path=str(path), exc_info=True)
        return NullResolver()
    _logger.info("geoip.database_loaded", build_date=resolver.build_date)
    return resolver


@lru_cache(maxsize=4)
def shared_resolver(path: Path | None) -> GeoResolver:
    """One process-wide resolver per path: the database is opened once, not per request."""
    return build_resolver(path)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometres (mean Earth radius 6371 km)."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = (
        math.sin((p2 - p1) / 2) ** 2
        + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    )
    return 2 * 6371.0 * math.asin(min(1.0, math.sqrt(a)))
