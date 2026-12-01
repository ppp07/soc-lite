from typing import Any

import pytest
from pydantic import ValidationError

from app.core.config import Environment, LogLevel, Settings


def make(**kwargs: Any) -> Settings:
    return Settings(_env_file=None, **kwargs)


# Test-only values that satisfy the production guards (not real credentials).
PROD_OK: dict[str, Any] = {
    "environment": "production",
    "cors_allowed_origins": ["https://example.com"],
    "mongodb_uri": "mongodb://app:pw@mongo:27017/soclite",
    "jwt_secret": "x" * 48,
}


def test_defaults_are_safe() -> None:
    s = make()
    assert s.environment is Environment.DEVELOPMENT
    assert s.debug is False
    assert s.log_level is LogLevel.INFO
    assert s.cors_allowed_origins == ["http://localhost:5173"]


def test_reads_prefixed_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOC_ENVIRONMENT", "test")
    monkeypatch.setenv("SOC_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("SOC_LOG_JSON", "false")
    s = make()
    assert s.environment is Environment.TEST
    assert s.log_level is LogLevel.DEBUG
    assert s.log_json is False


def test_origins_parsed_from_comma_separated_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "SOC_CORS_ALLOWED_ORIGINS", "http://localhost:5173, https://App.Example.com/"
    )
    assert make().cors_allowed_origins == ["http://localhost:5173", "https://app.example.com"]


@pytest.mark.parametrize(
    "origin",
    [
        "*",
        "localhost:5173",
        "ftp://example.com",
        "http://example.com/path",
        "http://u:p@example.com",
    ],
)
def test_invalid_origins_rejected(origin: str) -> None:
    with pytest.raises(ValidationError):
        make(cors_allowed_origins=[origin])


@pytest.mark.parametrize("prefix", ["api/v1", "/api/v1/"])
def test_invalid_api_prefix_rejected(prefix: str) -> None:
    with pytest.raises(ValidationError):
        make(api_v1_prefix=prefix)


def test_production_requires_https_origins() -> None:
    with pytest.raises(ValidationError, match="https"):
        make(**{**PROD_OK, "cors_allowed_origins": ["http://example.com"]})


def test_production_rejects_debug() -> None:
    with pytest.raises(ValidationError, match="DEBUG"):
        make(**PROD_OK, debug=True)


def test_production_valid() -> None:
    s = make(**PROD_OK)
    assert s.is_production


def test_production_requires_mongodb_uri_with_credentials() -> None:
    with pytest.raises(ValidationError, match="SOC_MONGODB_URI"):
        make(**{**PROD_OK, "mongodb_uri": None})
    with pytest.raises(ValidationError, match="SOC_MONGODB_URI"):
        make(**{**PROD_OK, "mongodb_uri": "mongodb://mongo:27017"})


@pytest.mark.parametrize("secret", [None, "short", "change-me-" + "x" * 40])
def test_production_rejects_missing_weak_or_placeholder_jwt_secret(secret: str | None) -> None:
    with pytest.raises(ValidationError, match="SOC_JWT_SECRET"):
        make(**{**PROD_OK, "jwt_secret": secret})


def test_short_jwt_secret_rejected_everywhere() -> None:
    with pytest.raises(ValidationError, match="SOC_JWT_SECRET"):
        make(**{"jwt_secret": "short"})


def test_development_gets_ephemeral_distinct_jwt_secrets() -> None:
    a, b = make(), make()
    assert a.jwt_secret is not None
    assert b.jwt_secret is not None
    assert len(a.jwt_secret.get_secret_value()) >= 32
    assert a.jwt_secret.get_secret_value() != b.jwt_secret.get_secret_value()


def test_secrets_are_masked_in_repr() -> None:
    s = make(**PROD_OK)
    assert "pw@" not in repr(s)
    assert "x" * 48 not in repr(s)


def test_trusted_proxies_parsed_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOC_TRUSTED_PROXIES", "10.0.0.0/8, 192.168.1.1")
    assert [str(n) for n in make().trusted_proxies] == ["10.0.0.0/8", "192.168.1.1/32"]


def test_trusted_proxies_default_empty_and_invalid_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert make().trusted_proxies == []
    monkeypatch.setenv("SOC_TRUSTED_PROXIES", "not-a-cidr")
    with pytest.raises(ValueError):  # noqa: PT011
        make()


def test_ingest_rate_limit_must_cover_one_batch() -> None:
    with pytest.raises(ValidationError, match="INGEST_RATE_LIMIT"):
        make(ingest_rate_limit_per_minute=100, ingest_max_batch_size=500)


def test_mongodb_credentials_must_be_paired() -> None:
    with pytest.raises(ValidationError, match="together"):
        make(mongodb_username="app")


def test_production_accepts_separate_mongodb_credentials() -> None:
    values = {**PROD_OK, "mongodb_uri": "mongodb://mongo:27017/soclite"}
    with pytest.raises(ValidationError, match="SOC_MONGODB_URI"):
        make(**values)
    ok = make(**values, mongodb_username="app", mongodb_password="p@ss/w:rd?#")
    assert ok.mongodb_password is not None
    assert "p@ss" not in repr(ok)


def test_client_accepts_password_with_url_special_characters() -> None:
    from app.db.client import create_client

    settings = make(
        mongodb_uri="mongodb://mongo:27017/soclite",
        mongodb_username="app",
        mongodb_password="p@ss/w:rd?#%",
    )
    client = create_client(settings)  # an unescaped password inside a URI would raise here
    assert client is not None


def test_refresh_cookie_secure_is_automatic_and_forced_in_production() -> None:
    assert make().refresh_cookie_is_secure is False  # plain-http localhost development
    assert make(refresh_cookie_secure=True).refresh_cookie_is_secure is True
    assert make(**PROD_OK).refresh_cookie_is_secure is True


def test_production_rejects_insecure_refresh_cookie() -> None:
    with pytest.raises(ValueError, match="REFRESH_COOKIE_SECURE"):
        make(**PROD_OK, refresh_cookie_secure=False)
    assert make(**PROD_OK, refresh_cookie_secure=True).refresh_cookie_is_secure is True


def test_refresh_policy_defaults() -> None:
    s = make()
    assert (s.refresh_idle_hours, s.refresh_absolute_days) == (8, 30)
