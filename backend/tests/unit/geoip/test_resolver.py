"""GeoIP resolver: offline MMDB lookup and graceful handling of every unresolvable input."""

from pathlib import Path

import pytest

from app.core.config import Settings
from app.modules.geoip import MmdbResolver, NullResolver, build_resolver
from app.modules.geoip.resolver import haversine_km, parse_record, shared_resolver
from tests.geo_fixture import (
    BAD_RECORD_IP,
    COUNTRY_ONLY_IP,
    LONDON_IP,
    NO_RADIUS_IP,
    NYC_IP,
    build_test_db,
)


@pytest.fixture(scope="module")
def db_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build_test_db(tmp_path_factory.mktemp("geo") / "test.mmdb")


@pytest.fixture
def resolver(db_path: Path) -> MmdbResolver:
    return MmdbResolver(db_path)


def test_resolves_a_public_address(resolver: MmdbResolver) -> None:
    geo = resolver.lookup(LONDON_IP)
    assert geo is not None
    assert (geo.country_code, geo.country, geo.city) == ("GB", "United Kingdom", "London")
    assert geo.has_coordinates
    assert geo.accuracy_radius_km == 20
    assert resolver.available
    assert resolver.build_date is not None


@pytest.mark.parametrize(
    "ip",
    [
        "10.1.2.3",  # private
        "192.168.0.7",
        "172.16.5.5",
        "127.0.0.1",  # loopback
        "169.254.1.1",  # link-local
        "0.0.0.0",  # noqa: S104 - unspecified address as test input
        "224.0.0.1",  # multicast
        "240.0.0.1",  # reserved
        "100.64.0.1",  # CGNAT
        "203.0.113.9",  # documentation range
        "::1",
        "fe80::1",
        "fc00::1",
        "2001:db8::1",
        "::ffff:10.0.0.1",  # IPv4-mapped private
    ],
)
def test_private_and_reserved_addresses_are_never_looked_up(
    resolver: MmdbResolver, ip: str
) -> None:
    assert resolver.lookup(ip) is None


@pytest.mark.parametrize("ip", ["", "not-an-ip", "999.1.1.1", "1.2.3", " 8.8.8.8", "8.8.8.8/24"])
def test_invalid_input_returns_none_instead_of_raising(resolver: MmdbResolver, ip: str) -> None:
    assert resolver.lookup(ip) is None


def test_a_public_address_absent_from_the_database_is_unknown(resolver: MmdbResolver) -> None:
    assert resolver.lookup("1.1.1.1") is None


def test_ipv6_against_an_ipv4_only_database_is_unknown_not_an_error(resolver: MmdbResolver) -> None:
    assert resolver.lookup("2606:4700:4700::1111") is None


def test_country_only_record_has_no_coordinates(resolver: MmdbResolver) -> None:
    geo = resolver.lookup(COUNTRY_ONLY_IP)
    assert geo is not None
    assert geo.country_code == "CH"
    assert not geo.has_coordinates


def test_missing_accuracy_radius_is_none(resolver: MmdbResolver) -> None:
    geo = resolver.lookup(NO_RADIUS_IP)
    assert geo is not None
    assert geo.accuracy_radius_km is None


def test_a_record_without_a_usable_country_is_unknown(resolver: MmdbResolver) -> None:
    assert resolver.lookup(BAD_RECORD_IP) is None


def test_lookup_is_cached_and_the_cache_is_bounded(resolver: MmdbResolver) -> None:
    assert resolver.lookup(NYC_IP) is resolver.lookup(NYC_IP)
    for i in range(100_100):
        resolver.lookup(f"9.{i % 256}.{(i // 256) % 256}.{i % 7}")
    assert len(resolver._cache) <= 100_000


@pytest.mark.parametrize(
    "record",
    [
        None,
        "x",
        {},
        {"country": "GB"},
        {"country": {}},
        {"country": {"iso_code": 5}},
        {"country": {"iso_code": "G"}},
        {"country": {"iso_code": "GBR"}},
        {"country": {"iso_code": "1B"}},
        {"registered_country": {"iso_code": "GB"}},  # not where the user is
    ],
)
def test_parse_record_rejects_unusable_records(record: object) -> None:
    assert parse_record(record) is None


def test_parse_record_drops_invalid_coordinates_but_keeps_the_country() -> None:
    geo = parse_record(
        {
            "country": {"iso_code": "gb"},
            "location": {"latitude": 123.0, "longitude": 10.0, "accuracy_radius": -5},
        }
    )
    assert geo is not None
    assert geo.country_code == "GB"
    assert not geo.has_coordinates
    assert geo.accuracy_radius_km is None


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), True, "1.0"])
def test_parse_record_rejects_non_finite_or_non_numeric_coordinates(bad: object) -> None:
    geo = parse_record(
        {"country": {"iso_code": "GB"}, "location": {"latitude": bad, "longitude": 1.0}}
    )
    assert geo is not None
    assert not geo.has_coordinates


def test_names_are_bounded_and_stripped_of_control_characters() -> None:
    geo = parse_record({"country": {"iso_code": "GB", "names": {"en": "Uni\x00ted\n" + "x" * 500}}})
    assert geo is not None
    assert geo.country is not None
    assert "\x00" not in geo.country
    assert "\n" not in geo.country
    assert len(geo.country) <= 64


def test_no_path_is_a_null_resolver() -> None:
    resolver = build_resolver(None)
    assert isinstance(resolver, NullResolver)
    assert not resolver.available
    assert resolver.lookup(NYC_IP) is None
    assert resolver.build_date is None


def test_a_missing_database_file_degrades_to_null(tmp_path: Path) -> None:
    assert isinstance(build_resolver(tmp_path / "absent.mmdb"), NullResolver)


def test_a_corrupt_database_file_degrades_to_null(tmp_path: Path) -> None:
    bad = tmp_path / "bad.mmdb"
    bad.write_bytes(b"this is not a database" * 50)
    assert isinstance(build_resolver(bad), NullResolver)


def test_shared_resolver_opens_the_database_once(db_path: Path) -> None:
    shared_resolver.cache_clear()
    assert shared_resolver(db_path) is shared_resolver(db_path)
    shared_resolver.cache_clear()


def test_settings_treat_an_empty_geoip_path_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOC_GEOIP_DB_PATH", "")
    assert Settings().geoip_db_path is None
    monkeypatch.setenv("SOC_GEOIP_DB_PATH", "/data/geo.mmdb")
    assert Settings().geoip_db_path == Path("/data/geo.mmdb")


def test_haversine_matches_a_known_distance() -> None:
    # London to New York is about 5,570 km.
    assert haversine_km(51.5074, -0.1278, 40.7128, -74.0060) == pytest.approx(5570, abs=25)
    assert haversine_km(10, 10, 10, 10) == 0
    assert haversine_km(0, 0, 0, 180) == pytest.approx(20015, abs=10)
