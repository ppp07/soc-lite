"""Environment-based application configuration (pydantic-settings).

All settings are read from ``SOC_*`` environment variables (or a local, git-ignored
``.env`` file). Secrets must never have defaults committed to the repository.
"""

import secrets
from enum import StrEnum
from functools import lru_cache
from ipaddress import IPv4Network, IPv6Network, ip_network
from pathlib import Path
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

MIN_JWT_SECRET_LENGTH = 32


class Environment(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class LogLevel(StrEnum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


def _normalize_origin(origin: str) -> str:
    """Validate a CORS origin (scheme + host[:port], no path) and normalize it."""
    value = origin.strip().rstrip("/")
    if value == "*":
        msg = "wildcard CORS origin '*' is not allowed; list explicit origins"
        raise ValueError(msg)
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        msg = f"invalid CORS origin {origin!r}: expected e.g. http://localhost:5173"
        raise ValueError(msg)
    if parts.path or parts.query or parts.fragment or parts.username or parts.password:
        msg = f"invalid CORS origin {origin!r}: must not contain a path, query or credentials"
        raise ValueError(msg)
    return f"{parts.scheme}://{parts.netloc}".lower()


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SOC_",
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SOC-Lite"
    environment: Environment = Environment.DEVELOPMENT
    debug: bool = False

    api_v1_prefix: str = "/api/v1"

    log_level: LogLevel = LogLevel.INFO
    # JSON lines for machines; human-friendly console output when False.
    log_json: bool = True

    # Origins allowed to call the API from a browser (the SPA). Comma-separated in env.
    cors_allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://localhost:5173"]
    )
    cors_max_age_seconds: int = Field(default=600, ge=0, le=86400)

    # --- MongoDB -------------------------------------------------------------------------
    # Full connection string for the least-privilege application user (never the root
    # account). Optional in development/test so the API can start without a database;
    # required, with credentials, in production.
    mongodb_uri: SecretStr | None = None
    # Optional separate credentials, passed to the driver as-is. Prefer these to embedding
    # them in the URI: no percent-encoding is needed, so any password character works.
    mongodb_username: str | None = Field(default=None, min_length=1)
    mongodb_password: SecretStr | None = None
    mongodb_db: str = Field(default="soclite", pattern=r"^[A-Za-z0-9_-]{1,63}$")
    mongodb_timeout_ms: int = Field(default=3000, ge=100, le=60000)

    # --- Authentication ------------------------------------------------------------------
    # HMAC signing key for access tokens. No default: development/test get an ephemeral
    # random key (tokens die on restart); production refuses to start without one.
    jwt_secret: SecretStr | None = None
    jwt_issuer: str = "soc-lite"
    jwt_audience: str = "soc-lite-api"
    access_token_ttl_minutes: int = Field(default=15, ge=1, le=60)

    # Refresh tokens (ADR-0004 / ADR-0011). Idle expiry slides on each rotation; the absolute
    # limit is measured from the login that started the token family and never extends.
    refresh_idle_hours: int = Field(default=8, ge=1, le=72)
    refresh_absolute_days: int = Field(default=30, ge=1, le=90)
    # Window in which a second use of an already-rotated token is treated as a concurrent
    # request (409, no revocation) rather than theft.
    refresh_reuse_grace_seconds: int = Field(default=10, ge=0, le=60)
    refresh_rate_limit_per_minute: int = Field(default=30, ge=1)  # per client IP
    # None = automatic: Secure in production, off elsewhere (plain-http localhost). Production
    # always forces Secure; setting this to false there is rejected at startup.
    refresh_cookie_secure: bool | None = None

    # Reverse proxies whose X-Forwarded-For header is trusted (comma-separated CIDRs). Empty =
    # never trust the header (the socket peer address is the client). Set this when running
    # behind nginx/a load balancer, otherwise every client appears as the proxy address.
    trusted_proxies: Annotated[list[IPv4Network | IPv6Network], NoDecode] = Field(
        default_factory=list
    )

    # --- Realtime (SSE invalidation stream) ------------------------------------------------
    sse_heartbeat_seconds: int = Field(default=20, ge=1, le=120)  # also the user re-check period
    sse_max_subscribers: int = Field(default=200, ge=1, le=10_000)
    sse_max_per_user: int = Field(default=5, ge=1, le=50)

    # --- Ingestion limits ----------------------------------------------------------------
    ingest_max_body_bytes: int = Field(default=1_048_576, ge=1024, le=10_485_760)
    ingest_max_batch_size: int = Field(default=500, ge=1, le=5000)
    ingest_rate_limit_per_minute: int = Field(default=600, ge=1)  # per API key (events)
    login_rate_limit_per_minute: int = Field(default=10, ge=1)  # per client IP
    login_max_failures: int = Field(default=5, ge=1)  # account lockout threshold
    login_lockout_minutes: int = Field(default=15, ge=1)
    event_retention_days: int = Field(default=30, ge=0)  # 0 disables the TTL index

    # --- Detection -----------------------------------------------------------------------
    # Seconds between automatic detection runs inside the API process; 0 = off (run on demand
    # via POST /detection/run or ``python -m app.cli detect``).
    detection_interval_seconds: int = Field(default=0, ge=0, le=86_400)
    # Extra history evaluated beyond each rule's own window, to tolerate gaps between runs and
    # late-arriving events. Re-evaluating old events is harmless: alerts are deduplicated.
    detection_lookback_slack_seconds: int = Field(default=900, ge=0, le=86_400)
    # Hard cap on events loaded per scan (newest kept); a truncated scan is logged and reported.
    detection_max_events_per_scan: int = Field(default=100_000, ge=1_000, le=1_000_000)
    # Late arrivals: events stored within the last ``late_ingest_window`` seconds but stamped up
    # to ``late_max_age`` seconds ago are evaluated even when older than a rule's lookback (a
    # forwarder catching up). Detection windows still use event time. 0 disables. The ingest
    # window must be at least the run interval plus slack, or a late batch can fall between runs.
    # Long-horizon rules (24h up to 7d): hard cap on authentication events loaded for them. A
    # scan that hits it is NOT evaluated (partial history would distort distinct-entity counts
    # and ratios); the rules are reported as skipped in the run summary instead.
    detection_slow_max_events: int = Field(default=200_000, ge=10_000, le=500_000)
    detection_late_max_age_seconds: int = Field(default=86_400, ge=0, le=604_800)
    detection_late_ingest_window_seconds: int = Field(default=3_600, ge=60, le=86_400)

    # --- Incident auto-grouping (ADR-0018) -----------------------------------------------------
    # Off by default (like the detection interval): grouping runs after each scheduled detection
    # run and on demand (POST /incidents/correlate, ``python -m app.cli correlate``). It only
    # creates and updates incident records; it never acts on anything outside SOC-Lite.
    incident_correlation_enabled: bool = False
    # Alerts are related only if they share an entity AND their time ranges are at most this far
    # apart. Time proximity alone never groups anything.
    incident_correlation_window_seconds: int = Field(default=3600, ge=60, le=86_400)
    # How far back unlinked alerts are considered each run.
    incident_correlation_lookback_seconds: int = Field(default=86_400, ge=3_600, le=604_800)
    # Alerts below this severity (and the weak rules) can join an incident but never start one.
    incident_min_severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    # A single alert at or above this severity starts an incident by itself.
    incident_solo_min_severity: Literal["info", "low", "medium", "high", "critical"] = "high"
    # Otherwise this many related qualifying alerts are needed.
    incident_min_alerts: int = Field(default=2, ge=1, le=20)
    # A matching alert reopens a resolved incident within this long after resolution (0 = never;
    # a new incident is made instead). Closed incidents are never touched.
    incident_reopen_window_seconds: int = Field(default=86_400, ge=0, le=2_592_000)
    incident_max_alerts_per_run: int = Field(default=2_000, ge=100, le=20_000)

    # Simulated response playbooks (ADR-0019). Everything they do stays inside SOC-Lite: there is
    # no setting that enables a real action, because no such code path exists.
    # False: whoever requested a run can never approve it (four-eyes). True is for a deployment
    # with a single administrator and is recorded in the audit trail as a self-approval.
    response_allow_self_approval: bool = False
    # A run whose heartbeat is older than this is treated as interrupted and closed out.
    response_stale_after_seconds: int = Field(default=300, ge=30, le=86_400)
    response_max_active_executions: int = Field(default=200, ge=1, le=10_000)

    # --- GeoIP (ADR-0017) ----------------------------------------------------------------------
    # Path to a local MaxMind-format (MMDB) city or country database. Empty = no GeoIP: the geo
    # rules report themselves skipped. The file is read locally; addresses are never sent out.
    geoip_db_path: Path | None = None

    # --- ML anomaly detection (advisory; ADR-0006) ---------------------------------------------
    # Master switch for scoring. Scoring never runs inside a request: it is a background task,
    # a CLI command, or an admin-triggered background run. Off by default.
    ml_enabled: bool = False
    ml_interval_seconds: int = Field(default=0, ge=0, le=86_400)  # 0 = no automatic runs
    # Directory holding model artifacts (written by ``python -m app.cli ml-train`` only; there is
    # no upload path). Must be owner-only (0700) and not writable by group/other.
    ml_model_dir: str = "var/ml-models"
    ml_window_seconds: int = Field(default=900, ge=60, le=3_600)  # one feature window per entity
    ml_lookback_seconds: int = Field(default=3_600, ge=300, le=86_400)  # history scored per run
    # A window with fewer events than this is not scored: too little evidence to call unusual.
    ml_min_events_per_window: int = Field(default=5, ge=1, le=10_000)
    # Hard bounds on one run, so inference time and alert volume stay bounded.
    ml_max_events_per_scan: int = Field(default=100_000, ge=1_000, le=1_000_000)
    ml_max_windows_per_run: int = Field(default=5_000, ge=10, le=100_000)
    ml_max_alerts_per_run: int = Field(default=25, ge=1, le=500)
    ml_inference_timeout_seconds: int = Field(default=30, ge=1, le=600)
    # Training refuses to produce a model from fewer feature windows than this.
    ml_min_training_windows: int = Field(default=300, ge=50, le=1_000_000)

    @field_validator("geoip_db_path", mode="before")
    @classmethod
    def _empty_geoip_path_is_none(cls, value: object) -> object:
        return None if isinstance(value, str) and not value.strip() else value

    @field_validator("cors_allowed_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [item for item in (part.strip() for part in value.split(",")) if item]
        return value

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _parse_trusted_proxies(cls, value: object) -> object:
        if isinstance(value, str):
            return [ip_network(p.strip(), strict=False) for p in value.split(",") if p.strip()]
        return value

    @field_validator("cors_allowed_origins")
    @classmethod
    def _validate_origins(cls, value: list[str]) -> list[str]:
        return [_normalize_origin(origin) for origin in value]

    @field_validator("api_v1_prefix")
    @classmethod
    def _validate_prefix(cls, value: str) -> str:
        if not value.startswith("/") or value.endswith("/"):
            msg = "api_v1_prefix must start with '/' and must not end with '/'"
            raise ValueError(msg)
        return value

    @model_validator(mode="after")
    def _production_guards(self) -> Self:
        if self.environment is Environment.PRODUCTION:
            if self.debug:
                msg = "SOC_DEBUG must be false in production"
                raise ValueError(msg)
            uri = self.mongodb_uri.get_secret_value() if self.mongodb_uri else ""
            separate = bool(self.mongodb_username and self.mongodb_password)
            if not uri.startswith(("mongodb://", "mongodb+srv://")) or not ("@" in uri or separate):
                msg = (
                    "SOC_MONGODB_URI with credentials (in the URI, or via SOC_MONGODB_USERNAME "
                    "and SOC_MONGODB_PASSWORD) is required in production"
                )
                raise ValueError(msg)
            secret = self.jwt_secret.get_secret_value() if self.jwt_secret else ""
            if len(secret) < MIN_JWT_SECRET_LENGTH or secret.lower().startswith("change"):
                msg = (
                    f"SOC_JWT_SECRET must be a random value of at least "
                    f"{MIN_JWT_SECRET_LENGTH} characters in production"
                )
                raise ValueError(msg)
            if self.refresh_cookie_secure is False:
                msg = "SOC_REFRESH_COOKIE_SECURE must not be false in production"
                raise ValueError(msg)
            insecure = [o for o in self.cors_allowed_origins if not o.startswith("https://")]
            if insecure:
                msg = f"production CORS origins must use https: {insecure}"
                raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _mongodb_credentials_pair(self) -> Self:
        if bool(self.mongodb_username) != bool(self.mongodb_password):
            msg = "SOC_MONGODB_USERNAME and SOC_MONGODB_PASSWORD must be set together"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _ingest_limits_consistent(self) -> Self:
        if self.ingest_rate_limit_per_minute < self.ingest_max_batch_size:
            msg = "SOC_INGEST_RATE_LIMIT_PER_MINUTE must be >= SOC_INGEST_MAX_BATCH_SIZE"
            raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def _jwt_secret_policy(self) -> Self:
        if self.jwt_secret is None:
            # Ephemeral per-process key (non-production only; production is rejected above).
            self.jwt_secret = SecretStr(secrets.token_urlsafe(48))
        elif len(self.jwt_secret.get_secret_value()) < MIN_JWT_SECRET_LENGTH:
            msg = f"SOC_JWT_SECRET must be at least {MIN_JWT_SECRET_LENGTH} characters"
            raise ValueError(msg)
        return self

    @property
    def refresh_cookie_is_secure(self) -> bool:
        if self.is_production:
            return True
        return bool(self.refresh_cookie_secure)

    @property
    def is_production(self) -> bool:
        return self.environment is Environment.PRODUCTION


@lru_cache
def get_settings() -> Settings:
    return Settings()
