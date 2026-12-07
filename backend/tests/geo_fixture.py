"""A tiny synthetic MMDB for tests (no real GeoIP data, no download, no network).

Networks are real *public* ranges so they pass the 'is global' check, but the places assigned to
them are invented for testing. Never use these as facts about those addresses.
"""

from pathlib import Path
from typing import Any

from mmdb_writer import MMDBWriter
from netaddr import IPSet

LONDON_IP = "81.2.69.10"
NYC_IP = "8.8.8.8"
TOKYO_IP = "202.196.224.5"
PARIS_IP = "88.1.1.1"  # ~340 km from London: under the default minimum distance
COUNTRY_ONLY_IP = "9.9.9.9"  # country, no coordinates
NO_RADIUS_IP = "4.4.4.4"  # coordinates, no accuracy radius (DB-IP style)
BAD_RECORD_IP = "5.5.5.5"  # record without a usable country


def _city(
    code: str, name: str, city: str, lat: float, lon: float, radius: int | None = 20
) -> dict[str, Any]:
    location: dict[str, Any] = {"latitude": lat, "longitude": lon}
    if radius is not None:
        location["accuracy_radius"] = radius
    return {
        "country": {"iso_code": code, "names": {"en": name}},
        "city": {"names": {"en": city}},
        "location": location,
    }


def build_test_db(path: Path) -> Path:
    writer = MMDBWriter(
        ip_version=4, database_type="Synthetic-City", languages=["en"], description={"en": "test"}
    )
    records: dict[str, dict[str, Any]] = {
        "81.2.69.0/24": _city("GB", "United Kingdom", "London", 51.5074, -0.1278),
        "8.8.8.0/24": _city("US", "United States", "New York", 40.7128, -74.0060),
        "202.196.224.0/24": _city("JP", "Japan", "Tokyo", 35.6762, 139.6503),
        "88.1.1.0/24": _city("FR", "France", "Paris", 48.8566, 2.3522),
        "9.9.9.0/24": {"country": {"iso_code": "CH", "names": {"en": "Switzerland"}}},
        "4.4.4.0/24": _city("DE", "Germany", "Berlin", 52.52, 13.405, radius=None),
        "5.5.5.0/24": {"country": {"iso_code": "XYZ"}, "location": {"latitude": 999.0}},
    }
    for network, record in records.items():
        writer.insert_network(IPSet([network]), record)
    writer.to_db_file(str(path))
    return path
