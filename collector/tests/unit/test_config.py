from datetime import UTC
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest

from soc_collector.cli import describe, main
from soc_collector.config import Config, Options, load_config, parse_config
from soc_collector.errors import ConfigError
from soc_collector.secrets import ENV_API_KEY, ENV_API_KEY_FILE
from tests.conftest import FAKE_KEY, base_config

ENV = {ENV_API_KEY: FAKE_KEY}


def parse(data: dict[str, Any] | None = None, environ: dict[str, str] | None = None) -> Config:
    return parse_config(
        data if data is not None else base_config(), ENV if environ is None else environ
    )


def test_minimal_valid_config_uses_safe_defaults() -> None:
    config = parse()
    assert config.options == Options()  # sudo_log_args=False, include_raw=False, from_start=False
    assert not config.options.sudo_log_args
    assert not config.options.include_raw
    assert not config.options.from_start
    assert config.host_ip is None  # no automatic fallback
    assert config.server.ingest_url == "https://soc.example.org/api/v1/ingest/events"
    assert config.server.api_key.reveal() == FAKE_KEY
    assert config.sources[0].tz == ZoneInfo("Europe/Berlin")


# --- credentials ---------------------------------------------------------------------------


def test_api_key_in_toml_is_rejected_without_echo() -> None:
    data = base_config(server={"url": "https://s.example", "api_key": FAKE_KEY})
    with pytest.raises(ConfigError, match="must not be stored") as info:
        parse(data)
    assert FAKE_KEY not in str(info.value)


def test_missing_credentials_fail_closed() -> None:
    with pytest.raises(ConfigError, match="No API key"):
        parse(environ={})


def test_key_file_from_environment(key_file: Path) -> None:
    config = parse(environ={ENV_API_KEY_FILE: str(key_file)})
    assert config.server.api_key.reveal() == FAKE_KEY


def test_key_file_from_toml(key_file: Path) -> None:
    data = base_config(server={"url": "https://s.example", "api_key_file": str(key_file)})
    assert parse(data, environ={}).server.api_key.reveal() == FAKE_KEY


def test_unsafe_key_file_blocks_startup(key_file: Path) -> None:
    key_file.chmod(0o644)
    with pytest.raises(ConfigError, match="unsafe permissions"):
        parse(environ={ENV_API_KEY_FILE: str(key_file)})


def test_env_key_and_file_together_is_ambiguous(key_file: Path) -> None:
    with pytest.raises(ConfigError, match="exactly one"):
        parse(environ={ENV_API_KEY: FAKE_KEY, ENV_API_KEY_FILE: str(key_file)})


def test_empty_env_key_is_an_error_not_a_fallthrough() -> None:
    with pytest.raises(ConfigError, match="malformed"):
        parse(environ={ENV_API_KEY: ""})


# --- server url ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    ["ftp://s.example", "https://", "https://u:p@s.example", "https://s.example?x=1",
     "https://s.example#f", "https://s.example:notaport", "", None, 5],
)  # fmt: skip
def test_rejects_bad_urls(url: object) -> None:
    with pytest.raises(ConfigError):
        parse(base_config(server={"url": url}))


def test_plain_http_requires_loopback_or_explicit_opt_in() -> None:
    with pytest.raises(ConfigError, match="plain http"):
        parse(base_config(server={"url": "http://soc.internal:8000"}))
    assert parse(base_config(server={"url": "http://127.0.0.1:8000"})).server.base_url
    assert parse(base_config(server={"url": "http://localhost:8000"})).server.base_url
    opted = parse(base_config(server={"url": "http://backend:8000/", "allow_insecure_http": True}))
    assert opted.server.base_url == "http://backend:8000"


# --- timestamps timezone -------------------------------------------------------------------


def test_timezone_is_required_no_silent_utc() -> None:
    data = base_config(sources=[{"path": "/var/log/auth.log"}])
    with pytest.raises(ConfigError, match="There is no default"):
        parse(data)


def test_utc_must_be_explicit_and_works() -> None:
    data = base_config(sources=[{"path": "/var/log/auth.log", "timestamp_timezone": "UTC"}])
    assert parse(data).sources[0].tz is UTC


@pytest.mark.parametrize("zone", ["Mars/Olympus", "../etc/passwd", "", 3])
def test_rejects_unknown_zone(zone: object) -> None:
    data = base_config(sources=[{"path": "/var/log/auth.log", "timestamp_timezone": zone}])
    with pytest.raises(ConfigError):
        parse(data)


# --- host ip -------------------------------------------------------------------------------


def test_host_ip_valid_and_normalized() -> None:
    config = parse(base_config(collector={"state_dir": "/s", "host_ip": " 203.0.113.10 "}))
    assert config.host_ip == "203.0.113.10"


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "nonsense", 4])  # noqa: S104
def test_host_ip_rejects_loopback_unspecified_multicast_invalid(ip: object) -> None:
    with pytest.raises(ConfigError):
        parse(base_config(collector={"state_dir": "/s", "host_ip": ip}))


# --- options, sources, strictness ----------------------------------------------------------


def test_sensitive_options_default_off_and_must_be_boolean() -> None:
    with pytest.raises(ConfigError, match="true or false"):
        parse(base_config(options={"include_raw": "yes"}))
    on = parse(base_config(options={"include_raw": True, "sudo_log_args": True})).options
    assert on.include_raw
    assert on.sudo_log_args


@pytest.mark.parametrize(
    "options",
    [{"batch_size": 0}, {"batch_size": 501}, {"batch_size": 1.5}, {"batch_size": True},
     {"flush_interval_seconds": 0}, {"unknown": 1}],
)  # fmt: skip
def test_rejects_bad_options(options: dict[str, object]) -> None:
    with pytest.raises(ConfigError):
        parse(base_config(options=options))


def test_unknown_top_level_and_typos_rejected() -> None:
    with pytest.raises(ConfigError, match="unknown setting"):
        parse(base_config(surprise={}))
    with pytest.raises(ConfigError, match="unknown setting"):
        parse(base_config(sources=[{"path": "/a", "timestamp_timezone": "UTC", "tz": "UTC"}]))


@pytest.mark.parametrize("path", ["relative/auth.log", "/var/../etc/shadow", "", None])
def test_source_path_must_be_absolute_and_clean(path: object) -> None:
    with pytest.raises(ConfigError):
        parse(base_config(sources=[{"path": path, "timestamp_timezone": "UTC"}]))


def test_requires_a_source_and_rejects_duplicates() -> None:
    with pytest.raises(ConfigError, match="At least one"):
        parse(base_config(sources=[]))
    twice = {"path": "/var/log/auth.log", "timestamp_timezone": "UTC"}
    with pytest.raises(ConfigError, match="only once"):
        parse(base_config(sources=[twice, twice]))


def test_missing_sections() -> None:
    data = base_config()
    del data["collector"]
    with pytest.raises(ConfigError, match=r"\[collector\]"):
        parse(data)


# --- file loading and CLI ------------------------------------------------------------------


def write_toml(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "c.toml"
    path.write_text(text)
    return path


GOOD_TOML = """
[server]
url = "https://soc.example.org"
[collector]
state_dir = "/var/lib/soc-collector"
host_ip = "203.0.113.10"
[[sources]]
path = "/var/log/auth.log"
timestamp_timezone = "Europe/Berlin"
"""


def test_load_config_and_describe_never_shows_key(tmp_path: Path) -> None:
    config = load_config(write_toml(tmp_path, GOOD_TOML), ENV)
    text = describe(config)
    assert "203.0.113.10" in text
    assert FAKE_KEY not in text
    assert "soclite_" not in text


def test_load_config_errors(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Cannot read"):
        load_config(tmp_path / "missing.toml", ENV)
    with pytest.raises(ConfigError, match="not valid TOML"):
        load_config(write_toml(tmp_path, "[server\n"), ENV)


def test_example_config_parses(tmp_path: Path) -> None:
    example = Path(__file__).resolve().parents[2] / "config.example.toml"
    config = load_config(example, ENV)
    assert config.sources[0].timestamp_timezone == "Europe/Berlin"
    assert config.host_ip is None


def test_cli_check_config_ok_and_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    path = write_toml(tmp_path, GOOD_TOML)
    monkeypatch.setenv(ENV_API_KEY, FAKE_KEY)
    assert main(["check-config", "--config", str(path)]) == 0
    out = capsys.readouterr()
    assert "Configuration OK" in out.out
    assert FAKE_KEY not in out.out + out.err

    monkeypatch.delenv(ENV_API_KEY)
    assert main(["check-config", "--config", str(path)]) == 2
    assert "No API key" in capsys.readouterr().err


def test_no_api_key_command_line_argument(capsys: pytest.CaptureFixture[str]) -> None:
    for flag in ("--api-key", "--key", "--token", "--password"):
        with pytest.raises(SystemExit) as exit_info:
            main(["check-config", "--config", "/x.toml", flag, "secret-value-123456"])
        assert exit_info.value.code == 2
        assert "secret-value-123456" not in capsys.readouterr().out


def test_missing_tz_database_fails_closed_but_explicit_utc_still_works(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from zoneinfo import ZoneInfoNotFoundError

    import soc_collector.config as config_module

    def no_database(_: str) -> object:
        raise ZoneInfoNotFoundError

    monkeypatch.setattr(config_module, "ZoneInfo", no_database)
    named = base_config(
        sources=[{"path": "/var/log/auth.log", "timestamp_timezone": "Europe/Berlin"}]
    )
    with pytest.raises(ConfigError, match="tz database"):
        parse(named)
    utc = base_config(sources=[{"path": "/var/log/auth.log", "timestamp_timezone": "UTC"}])
    assert parse(utc).sources[0].tz is UTC


def test_emit_preauth_close_defaults_off_and_must_be_boolean() -> None:
    assert parse().options.emit_preauth_close is False
    assert parse(base_config(options={"emit_preauth_close": True})).options.emit_preauth_close
    for bad in ("yes", 1, None):
        with pytest.raises(ConfigError, match="true or false"):
            parse(base_config(options={"emit_preauth_close": bad}))


def test_mapper_settings_follow_the_validated_configuration() -> None:
    from soc_collector.mapping import MapperSettings

    config = parse(
        base_config(
            collector={"state_dir": "/s", "host_ip": "198.51.100.7"},
            options={"include_raw": True, "sudo_log_args": True, "emit_preauth_close": True},
        )
    )
    mapper_settings = MapperSettings.from_config(config, "a" * 32)
    assert mapper_settings.host_ip == "198.51.100.7"
    assert (mapper_settings.include_raw, mapper_settings.sudo_log_args) == (True, True)
    assert mapper_settings.emit_preauth_close
    defaults = MapperSettings.from_config(parse(), "a" * 32)
    assert (defaults.host_ip, defaults.include_raw, defaults.sudo_log_args) == (None, False, False)
    assert not defaults.emit_preauth_close
