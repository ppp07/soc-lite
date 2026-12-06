"""Configuration loading and validation. Fails closed: any doubt is a ConfigError.

Nothing here creates files or opens network connections, and no error message includes a
credential. The API key is resolved from the environment or a permission-checked key file,
never from the TOML file or the command line.
"""

import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, tzinfo
from ipaddress import ip_address
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from soc_collector.errors import ConfigError
from soc_collector.parsers.web_base import ERROR_LEVELS
from soc_collector.parsers.webformat import FormatError, LogFormat, resolve_format
from soc_collector.secrets import (
    ENV_API_KEY,
    ENV_API_KEY_FILE,
    Secret,
    read_key_file,
    validate_key,
)

INGEST_PATH = "/api/v1/ingest/events"
SERVER_MAX_BATCH = 500  # the backend's default and hard ceiling is higher; stay conservative
MAX_SOURCES = 32


@dataclass(frozen=True, slots=True)
class ServerConfig:
    base_url: str
    api_key: Secret
    allow_insecure_http: bool
    timeout_seconds: float

    @property
    def ingest_url(self) -> str:
        return self.base_url + INGEST_PATH


SOURCE_KINDS = ("auth", "nginx_access", "nginx_error")
EMIT_POLICIES = ("errors", "all")
MAX_AUTH_PATHS = 64
MAX_AUTH_PATH_CHARS = 256


@dataclass(frozen=True, slots=True)
class SourceConfig:
    path: PurePosixPath
    timestamp_timezone: str  # as configured, for display
    tz: tzinfo  # used to interpret legacy syslog timestamps and the nginx error log
    kind: str = "auth"  # "auth" (the default, so existing configs are unchanged) or nginx_*
    log_format: LogFormat | None = None  # nginx_access only; None means ``combined``


@dataclass(frozen=True, slots=True)
class WebConfig:
    """Settings for the nginx sources (ADR-0015). One table for all of them: the mapper is shared.

    ``emit = "errors"`` publishes access lines with status >= 400 and requests nginx could not
    parse; ``"all"`` publishes every request (and will exceed the ingest rate limit on a busy
    site). ``auth_paths`` opts login endpoints into the authentication rules (failures only).
    """

    emit: str = "errors"
    auth_paths: tuple[str, ...] = ()
    auth_failure_statuses: tuple[int, ...] = (401, 403)
    include_query: bool = True  # the (redacted) query string is evidence; set false to drop it
    error_min_level: str = "warn"


@dataclass(frozen=True, slots=True)
class Options:
    sudo_log_args: bool = False
    include_raw: bool = False
    batch_size: int = 100
    flush_interval_seconds: float = 2.0
    from_start: bool = False
    # Each failed attempt also logs one pre-auth close line; emitting it doubles event volume.
    emit_preauth_close: bool = False


@dataclass(frozen=True, slots=True)
class RetryConfig:
    """Delivery retry policy. Defaults are conservative: a failing server is never hammered."""

    # Consecutive failed attempts for one batch before the failure is escalated: a transient
    # failure then shows as ``stalled`` (retries continue at the maximum delay, nothing is
    # dropped); an uncertain one (malformed response, TLS failure) halts delivery.
    max_attempts: int = 6
    base_delay_seconds: float = 1.0
    max_delay_seconds: float = 60.0
    jitter: float = 0.5  # 0 = none; 0.5 = each delay is 50-100% of the exponential value
    max_retry_after_seconds: float = 300.0  # a server's Retry-After is honoured up to this


@dataclass(frozen=True, slots=True)
class Config:
    server: ServerConfig
    state_dir: PurePosixPath
    host_ip: str | None  # None: local events are counted as unpublishable, never defaulted
    options: Options
    sources: tuple[SourceConfig, ...]
    retry: RetryConfig = field(default_factory=RetryConfig)
    web: WebConfig = field(default_factory=WebConfig)


def _table(data: Mapping[str, Any], name: str, *, required: bool) -> Mapping[str, Any]:
    value = data.get(name)
    if value is None:
        if required:
            msg = f"Missing required section [{name}]."
            raise ConfigError(msg)
        return {}
    if not isinstance(value, dict):
        msg = f"[{name}] must be a table."
        raise ConfigError(msg)
    return value


def _only(table: Mapping[str, Any], allowed: set[str], where: str) -> None:
    for key in table:
        if key == "api_key":
            msg = (
                f"{where}: an API key must not be stored in the configuration file. "
                f"Use {ENV_API_KEY} or a key file ({ENV_API_KEY_FILE})."
            )
            raise ConfigError(msg)
        if key not in allowed:
            msg = f"{where}: unknown setting {key!r}."
            raise ConfigError(msg)


def _bool(table: Mapping[str, Any], key: str, default: bool, where: str) -> bool:
    value = table.get(key, default)
    if not isinstance(value, bool):
        msg = f"{where}.{key} must be true or false."
        raise ConfigError(msg)
    return value


def _number(
    table: Mapping[str, Any], key: str, default: float, low: float, high: float, where: str
) -> float:
    value = table.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float) or not low <= value <= high:
        msg = f"{where}.{key} must be a number between {low} and {high}."
        raise ConfigError(msg)
    return float(value)


def _absolute(value: object, what: str) -> PurePosixPath:
    if not isinstance(value, str) or not value:
        msg = f"{what} must be a non-empty string."
        raise ConfigError(msg)
    path = PurePosixPath(value)
    if not path.is_absolute() or ".." in path.parts or "\x00" in value:
        msg = f"{what} must be an absolute path without '..'."
        raise ConfigError(msg)
    return path


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _server_url(value: object, *, allow_insecure_http: bool) -> str:
    if not isinstance(value, str) or not value:
        msg = "server.url is required."
        raise ConfigError(msg)
    try:
        parts = urlsplit(value)
        host = parts.hostname
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        msg = "server.url is not a valid URL."
        raise ConfigError(msg) from None
    if parts.scheme not in {"http", "https"} or not host:
        msg = "server.url must be an http(s) URL with a host."
        raise ConfigError(msg)
    if parts.username is not None or parts.password is not None:
        msg = "server.url must not contain credentials."
        raise ConfigError(msg)
    if parts.query or parts.fragment:
        msg = "server.url must not contain a query or fragment."
        raise ConfigError(msg)
    if parts.scheme == "http" and not allow_insecure_http and not _is_loopback(host):
        msg = (
            "server.url uses plain http to a non-loopback host. Use https, or set "
            "server.allow_insecure_http = true explicitly (isolated networks only)."
        )
        raise ConfigError(msg)
    return value.rstrip("/")


def _timezone(value: object, where: str) -> tuple[str, tzinfo]:
    if not isinstance(value, str) or not value:
        msg = (
            f"{where}.timestamp_timezone is required (an IANA zone name, or the literal "
            '"UTC" if the host logs in UTC). There is no default.'
        )
        raise ConfigError(msg)
    if value == "UTC":
        return value, UTC
    try:
        return value, ZoneInfo(value)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        msg = (
            f"{where}.timestamp_timezone {value!r} is not a known IANA zone "
            "(is the system tz database installed?)."
        )
        raise ConfigError(msg) from None


def _auth_path(value: object, where: str) -> str:
    if not isinstance(value, str) or not value.startswith("/"):
        msg = f"{where} must be a string starting with '/'."
        raise ConfigError(msg)
    if len(value) > MAX_AUTH_PATH_CHARS or not value.isprintable() or " " in value:
        msg = (
            f"{where} must be printable, without spaces, at most {MAX_AUTH_PATH_CHARS} characters."
        )
        raise ConfigError(msg)
    if "*" in value[:-1] or "?" in value:
        msg = f"{where}: '*' is only allowed as the last character, and '?' not at all."
        raise ConfigError(msg)
    return value


def _web_config(table: Mapping[str, Any]) -> WebConfig:
    where = "web"
    _only(
        table,
        {"emit", "auth_paths", "auth_failure_statuses", "include_query", "error_min_level"},
        where,
    )
    emit = table.get("emit", "errors")
    if emit not in EMIT_POLICIES:
        msg = f"web.emit must be one of {', '.join(EMIT_POLICIES)}."
        raise ConfigError(msg)
    level = table.get("error_min_level", "warn")
    if level not in ERROR_LEVELS:
        msg = f"web.error_min_level must be one of {', '.join(ERROR_LEVELS)}."
        raise ConfigError(msg)
    paths = table.get("auth_paths", [])
    if not isinstance(paths, list) or len(paths) > MAX_AUTH_PATHS:
        msg = f"web.auth_paths must be a list of at most {MAX_AUTH_PATHS} paths."
        raise ConfigError(msg)
    statuses = table.get("auth_failure_statuses", [401, 403])
    if (
        not isinstance(statuses, list)
        or not statuses
        or not all(
            isinstance(x, int) and not isinstance(x, bool) and 400 <= x <= 599 for x in statuses
        )
    ):
        msg = "web.auth_failure_statuses must be a non-empty list of status codes from 400 to 599."
        raise ConfigError(msg)
    return WebConfig(
        emit=emit,
        auth_paths=tuple(
            dict.fromkeys(_auth_path(p, f"web.auth_paths[{i}]") for i, p in enumerate(paths))
        ),
        auth_failure_statuses=tuple(dict.fromkeys(statuses)),
        include_query=_bool(table, "include_query", True, where),
        error_min_level=level,
    )


def _source(entry: Mapping[str, Any], where: str) -> SourceConfig:
    _only(entry, {"path", "kind", "timestamp_timezone", "log_format"}, where)
    kind = entry.get("kind", "auth")
    if kind not in SOURCE_KINDS:
        msg = f"{where}.kind must be one of {', '.join(SOURCE_KINDS)}."
        raise ConfigError(msg)
    path = _absolute(entry.get("path"), f"{where}.path")
    if kind != "nginx_access" and "log_format" in entry:
        msg = f'{where}.log_format is only valid for kind = "nginx_access".'
        raise ConfigError(msg)
    if kind == "nginx_access":
        # Every access-log time carries its own UTC offset, so a zone would only mislead.
        if "timestamp_timezone" in entry:
            msg = (
                f"{where}.timestamp_timezone is not used for nginx_access: "
                "$time_local and $time_iso8601 carry their own offset."
            )
            raise ConfigError(msg)
        template = entry.get("log_format", "combined")
        if not isinstance(template, str):
            msg = f"{where}.log_format must be a string."
            raise ConfigError(msg)
        try:
            log_format = resolve_format(template)
        except FormatError as exc:
            msg = f"{where}.log_format: {exc}"
            raise ConfigError(msg) from None
        return SourceConfig(path, "UTC", UTC, kind, log_format)
    name, tz = _timezone(entry.get("timestamp_timezone"), where)
    return SourceConfig(path, name, tz, kind)


def _host_ip(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        msg = "collector.host_ip must be a string."
        raise ConfigError(msg)
    try:
        ip = ip_address(value.strip())
    except ValueError:
        msg = "collector.host_ip is not a valid IP address."
        raise ConfigError(msg) from None
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        msg = (
            "collector.host_ip must be the host's real address, not an unspecified, multicast "
            "or loopback address."
        )
        raise ConfigError(msg)
    return str(ip)


def _api_key(server: Mapping[str, Any], environ: Mapping[str, str]) -> Secret:
    env_key = environ.get(ENV_API_KEY)
    env_file = environ.get(ENV_API_KEY_FILE)
    toml_file = server.get("api_key_file")
    if env_key is not None and (env_file is not None or toml_file is not None):
        msg = f"Both {ENV_API_KEY} and a key file are set; configure exactly one."
        raise ConfigError(msg)
    if env_key is not None:
        return validate_key(env_key, f"environment variable {ENV_API_KEY}")
    file_value = env_file if env_file is not None else toml_file
    if file_value is None:
        msg = f"No API key: set {ENV_API_KEY}, or {ENV_API_KEY_FILE} / server.api_key_file."
        raise ConfigError(msg)
    if not isinstance(file_value, str) or not file_value:
        msg = "The API key file path must be a non-empty string."
        raise ConfigError(msg)
    return read_key_file(Path(file_value))


def parse_config(data: Mapping[str, Any], environ: Mapping[str, str]) -> Config:
    _only(data, {"server", "collector", "options", "retry", "web", "sources"}, "config")

    server_t = _table(data, "server", required=True)
    _only(
        server_t,
        {"url", "api_key_file", "allow_insecure_http", "timeout_seconds"},
        "server",
    )
    allow_http = _bool(server_t, "allow_insecure_http", False, "server")
    server = ServerConfig(
        base_url=_server_url(server_t.get("url"), allow_insecure_http=allow_http),
        api_key=_api_key(server_t, environ),
        allow_insecure_http=allow_http,
        timeout_seconds=_number(server_t, "timeout_seconds", 10, 1, 120, "server"),
    )

    collector_t = _table(data, "collector", required=True)
    _only(collector_t, {"state_dir", "host_ip"}, "collector")

    options_t = _table(data, "options", required=False)
    _only(
        options_t,
        {
            "sudo_log_args",
            "include_raw",
            "batch_size",
            "flush_interval_seconds",
            "from_start",
            "emit_preauth_close",
        },
        "options",
    )
    batch = _number(options_t, "batch_size", 100, 1, SERVER_MAX_BATCH, "options")
    if batch != int(batch):
        msg = "options.batch_size must be a whole number."
        raise ConfigError(msg)
    options = Options(
        sudo_log_args=_bool(options_t, "sudo_log_args", False, "options"),
        include_raw=_bool(options_t, "include_raw", False, "options"),
        batch_size=int(batch),
        flush_interval_seconds=_number(
            options_t, "flush_interval_seconds", 2.0, 0.1, 60, "options"
        ),
        from_start=_bool(options_t, "from_start", False, "options"),
        emit_preauth_close=_bool(options_t, "emit_preauth_close", False, "options"),
    )

    retry_t = _table(data, "retry", required=False)
    _only(
        retry_t,
        {
            "max_attempts",
            "base_delay_seconds",
            "max_delay_seconds",
            "jitter",
            "max_retry_after_seconds",
        },
        "retry",
    )
    attempts = _number(retry_t, "max_attempts", 6, 1, 50, "retry")
    if attempts != int(attempts):
        msg = "retry.max_attempts must be a whole number."
        raise ConfigError(msg)
    retry = RetryConfig(
        max_attempts=int(attempts),
        base_delay_seconds=_number(retry_t, "base_delay_seconds", 1.0, 0.05, 300, "retry"),
        max_delay_seconds=_number(retry_t, "max_delay_seconds", 60.0, 1, 3600, "retry"),
        jitter=_number(retry_t, "jitter", 0.5, 0, 1, "retry"),
        max_retry_after_seconds=_number(
            retry_t, "max_retry_after_seconds", 300.0, 1, 3600, "retry"
        ),
    )
    if retry.base_delay_seconds > retry.max_delay_seconds:
        msg = "retry.base_delay_seconds must not exceed retry.max_delay_seconds."
        raise ConfigError(msg)

    raw_sources = data.get("sources")
    if not isinstance(raw_sources, list) or not raw_sources:
        msg = "At least one [[sources]] entry is required."
        raise ConfigError(msg)
    if len(raw_sources) > MAX_SOURCES:
        msg = f"At most {MAX_SOURCES} sources are supported."
        raise ConfigError(msg)
    sources: list[SourceConfig] = []
    for index, entry in enumerate(raw_sources):
        where = f"sources[{index}]"
        if not isinstance(entry, dict):
            msg = f"{where} must be a table."
            raise ConfigError(msg)
        sources.append(_source(entry, where))
    if len({s.path for s in sources}) != len(sources):
        msg = "Each source path may be listed only once."
        raise ConfigError(msg)

    return Config(
        server=server,
        state_dir=_absolute(collector_t.get("state_dir"), "collector.state_dir"),
        host_ip=_host_ip(collector_t.get("host_ip")),
        options=options,
        sources=tuple(sources),
        retry=retry,
        web=_web_config(_table(data, "web", required=False)),
    )


def load_config(path: Path, environ: Mapping[str, str]) -> Config:
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except OSError as exc:
        msg = f"Cannot read the configuration file {path}: {exc.strerror}."
        raise ConfigError(msg) from None
    except tomllib.TOMLDecodeError as exc:
        msg = f"The configuration file {path} is not valid TOML: {exc}."
        raise ConfigError(msg) from None
    return parse_config(data, environ)
