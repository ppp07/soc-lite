"""Source kinds and the [web] table (ADR-0015): defaults, validation, backward compatibility."""

from typing import Any

import pytest

from soc_collector.config import Config, WebConfig, parse_config
from soc_collector.errors import ConfigError
from soc_collector.parsers import COMBINED, COMMON, LineParser, WebAccessParser, WebErrorParser
from soc_collector.runner import _parser_for
from soc_collector.secrets import ENV_API_KEY
from tests.conftest import FAKE_KEY, base_config

ENV = {ENV_API_KEY: FAKE_KEY}


def parse(**overrides: Any) -> Config:
    return parse_config(base_config(**overrides), ENV)


def sources(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"sources": list(entries)}


def test_a_day12_config_is_unchanged() -> None:
    config = parse()
    assert [s.kind for s in config.sources] == ["auth"]
    assert config.sources[0].log_format is None
    assert config.web == WebConfig()
    assert (config.web.emit, config.web.error_min_level) == ("errors", "warn")
    assert config.web.auth_failure_statuses == (401, 403)
    assert config.web.auth_paths == ()


def test_all_three_kinds_with_their_own_requirements() -> None:
    config = parse(
        **sources(
            {"path": "/var/log/auth.log", "timestamp_timezone": "UTC"},
            {"path": "/var/log/nginx/access.log", "kind": "nginx_access"},
            {
                "path": "/var/log/nginx/error.log",
                "kind": "nginx_error",
                "timestamp_timezone": "Europe/Berlin",
            },
        )
    )
    assert [s.kind for s in config.sources] == ["auth", "nginx_access", "nginx_error"]
    assert config.sources[1].log_format is COMBINED  # the default
    kinds = [type(_parser_for(s, config)) for s in config.sources]
    assert kinds == [LineParser, WebAccessParser, WebErrorParser]


def test_access_log_format_names_and_templates() -> None:
    path = "/var/log/nginx/access.log"
    common = parse(**sources({"path": path, "kind": "nginx_access", "log_format": "common"}))
    assert common.sources[0].log_format is COMMON
    template = '$remote_addr - $remote_user [$time_local] "$request" $status'
    custom = parse(**sources({"path": path, "kind": "nginx_access", "log_format": template}))
    assert custom.sources[0].log_format is not None
    assert custom.sources[0].log_format.template == template


@pytest.mark.parametrize(
    "entry",
    [
        {"path": "/l", "kind": "syslog"},
        {"path": "/l", "kind": "nginx_error"},  # timezone required: there is no default
        {"path": "/l", "kind": "nginx_access", "timestamp_timezone": "UTC"},
        {"path": "/l", "kind": "nginx_access", "log_format": "main"},
        {"path": "/l", "kind": "nginx_access", "log_format": "$remote_addr"},
        {"path": "/l", "kind": "nginx_access", "log_format": 5},
        {
            "path": "/l",
            "kind": "nginx_access",
            "log_format": '$remote_addr [$time_local] "$request" $status "$http_cookie"',
        },
        {"path": "/l", "timestamp_timezone": "UTC", "log_format": "combined"},
        {"path": "/l", "kind": "nginx_error", "timestamp_timezone": "UTC", "log_format": "x"},
    ],
)
def test_bad_sources_are_config_errors(entry: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        parse(**sources(entry))


def test_header_variable_error_names_the_credential_risk() -> None:
    entry = {
        "path": "/l",
        "kind": "nginx_access",
        "log_format": '$remote_addr [$time_local] "$request" $status "$http_authorization"',
    }
    with pytest.raises(ConfigError, match="credentials"):
        parse(**sources(entry))


def test_web_table() -> None:
    config = parse(
        web={
            "emit": "all",
            "auth_paths": ["/login", "/api/auth/*", "/login"],
            "auth_failure_statuses": [401],
            "include_query": False,
            "error_min_level": "error",
        }
    )
    assert config.web == WebConfig(
        emit="all",
        auth_paths=("/login", "/api/auth/*"),  # de-duplicated, order kept
        auth_failure_statuses=(401,),
        include_query=False,
        error_min_level="error",
    )


@pytest.mark.parametrize(
    "web",
    [
        {"emit": "some"},
        {"error_min_level": "loud"},
        {"auth_paths": "/login"},
        {"auth_paths": ["login"]},
        {"auth_paths": ["/a*b"]},
        {"auth_paths": ["/a?b"]},
        {"auth_paths": ["/a b"]},
        {"auth_paths": ["/" + "a" * 300]},
        {"auth_paths": ["/x"] * 65},
        {"auth_paths": [5]},
        {"auth_failure_statuses": []},
        {"auth_failure_statuses": [200]},
        {"auth_failure_statuses": [600]},
        {"auth_failure_statuses": [True]},
        {"auth_failure_statuses": ["401"]},
        {"include_query": "yes"},
        {"unknown": 1},
        {"api_key": "x"},
    ],
)
def test_bad_web_settings_are_config_errors(web: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        parse(web=web)


def test_web_must_be_a_table() -> None:
    with pytest.raises(ConfigError):
        parse(web=["emit"])
