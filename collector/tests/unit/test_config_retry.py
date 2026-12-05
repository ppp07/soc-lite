"""Validation of the [retry] section and the delivery-related settings."""

import math
from typing import Any

import pytest

from soc_collector.config import RetryConfig, parse_config
from soc_collector.errors import ConfigError
from soc_collector.secrets import ENV_API_KEY
from tests.conftest import FAKE_KEY, base_config


def parse(**retry: Any) -> RetryConfig:
    data = base_config(retry=retry) if retry else base_config()
    return parse_config(data, {ENV_API_KEY: FAKE_KEY}).retry


def test_defaults_are_conservative() -> None:
    assert parse() == RetryConfig(
        max_attempts=6,
        base_delay_seconds=1.0,
        max_delay_seconds=60.0,
        jitter=0.5,
        max_retry_after_seconds=300.0,
    )


def test_values_are_applied() -> None:
    cfg = parse(
        max_attempts=3,
        base_delay_seconds=0.5,
        max_delay_seconds=10,
        jitter=0,
        max_retry_after_seconds=30,
    )
    assert (cfg.max_attempts, cfg.base_delay_seconds, cfg.max_delay_seconds) == (3, 0.5, 10)
    assert (cfg.jitter, cfg.max_retry_after_seconds) == (0, 30)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("max_attempts", 0), ("max_attempts", 51), ("max_attempts", 2.5), ("max_attempts", "3"),
        ("max_attempts", True), ("max_attempts", -1),
        ("base_delay_seconds", 0), ("base_delay_seconds", -1), ("base_delay_seconds", 301),
        ("base_delay_seconds", math.nan), ("base_delay_seconds", math.inf), ("base_delay_seconds", "1"),
        ("max_delay_seconds", 0.5), ("max_delay_seconds", 3601), ("max_delay_seconds", math.nan),
        ("jitter", -0.1), ("jitter", 1.1), ("jitter", math.nan), ("jitter", "0.5"), ("jitter", False),
        ("max_retry_after_seconds", 0), ("max_retry_after_seconds", 3601), ("max_retry_after_seconds", math.inf),
    ],
)  # fmt: skip
def test_invalid_values_are_rejected(key: str, value: Any) -> None:
    with pytest.raises(ConfigError, match=rf"retry\.{key}"):
        parse(**{key: value})


def test_base_delay_may_not_exceed_the_maximum() -> None:
    with pytest.raises(ConfigError, match="must not exceed"):
        parse(base_delay_seconds=30, max_delay_seconds=10)


def test_unknown_retry_settings_and_wrong_shapes_are_rejected() -> None:
    with pytest.raises(ConfigError, match="unknown setting"):
        parse(max_retries=3)
    with pytest.raises(ConfigError, match=r"\[retry\] must be a table"):
        parse_config(base_config(retry=5), {ENV_API_KEY: FAKE_KEY})


def test_an_api_key_cannot_be_smuggled_through_the_retry_table() -> None:
    with pytest.raises(ConfigError, match="must not be stored"):
        parse(api_key=FAKE_KEY)


@pytest.mark.parametrize("size", [0, 501, -5, 1.5, math.nan])
def test_batch_size_is_limited_to_the_server_maximum(size: Any) -> None:
    with pytest.raises(ConfigError, match="batch_size"):
        parse_config(base_config(options={"batch_size": size}), {ENV_API_KEY: FAKE_KEY})


def test_batch_size_500_is_allowed() -> None:
    config = parse_config(base_config(options={"batch_size": 500}), {ENV_API_KEY: FAKE_KEY})
    assert config.options.batch_size == 500


@pytest.mark.parametrize("seconds", [0, 121, -1, math.nan])
def test_timeout_is_validated(seconds: Any) -> None:
    data = base_config(server={"url": "https://s.example", "timeout_seconds": seconds})
    with pytest.raises(ConfigError, match="timeout_seconds"):
        parse_config(data, {ENV_API_KEY: FAKE_KEY})


def test_plain_http_to_a_remote_host_still_needs_the_explicit_opt_in() -> None:
    data = base_config(server={"url": "http://soc.example.org"})
    with pytest.raises(ConfigError, match="plain http"):
        parse_config(data, {ENV_API_KEY: FAKE_KEY})
