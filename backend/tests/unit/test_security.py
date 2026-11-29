from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pytest
from pydantic import SecretStr

from app.core.config import Settings
from app.core.errors import UnauthorizedError
from app.core.security import (
    JWT_ALGORITHM,
    create_access_token,
    decode_access_token,
    hash_password,
    validate_password_policy,
    verify_password,
)

GOOD_PASSWORD = "correct horse battery staple"


def make_settings(**kwargs: Any) -> Settings:
    values: dict[str, Any] = {"jwt_secret": SecretStr("s" * 40), **kwargs}
    return Settings(_env_file=None, **values)


def test_hash_is_argon2id_salted_and_never_plaintext() -> None:
    first, second = hash_password(GOOD_PASSWORD), hash_password(GOOD_PASSWORD)
    assert first.startswith("$argon2id$")
    assert GOOD_PASSWORD not in first
    assert first != second  # unique salt per hash


def test_verify_password() -> None:
    hashed = hash_password(GOOD_PASSWORD)
    assert verify_password(GOOD_PASSWORD, hashed)
    assert not verify_password("wrong password entirely", hashed)
    assert not verify_password(GOOD_PASSWORD, None)  # unknown user path


@pytest.mark.parametrize(
    ("password", "username"),
    [
        ("short", None),
        ("a" * 129, None),
        ("password1234", None),
        ("aaaaaaaaaaaaaaaa", None),
        ("my-alice-secret-1", "alice"),
    ],
)
def test_password_policy_rejects(password: str, username: str | None) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - message is user-facing, checked elsewhere
        validate_password_policy(password, username=username)


def test_password_policy_accepts_good_password() -> None:
    validate_password_policy(GOOD_PASSWORD, username="alice")


def test_token_round_trip() -> None:
    settings = make_settings()
    issued = create_access_token(settings, user_id="u1", role="analyst")
    claims = decode_access_token(settings, issued.token)
    assert (claims.user_id, claims.role, claims.jti) == ("u1", "analyst", issued.jti)
    assert issued.expires_at - datetime.now(UTC) <= timedelta(minutes=15, seconds=1)


def test_token_contains_required_claims() -> None:
    settings = make_settings()
    token = create_access_token(settings, user_id="u1", role="viewer").token
    payload = jwt.decode(token, options={"verify_signature": False})
    assert {"sub", "role", "exp", "iat", "jti", "iss", "aud"} <= set(payload)


def test_expired_token_rejected() -> None:
    settings = make_settings()
    old = datetime.now(UTC) - timedelta(hours=1)
    token = create_access_token(settings, user_id="u1", role="viewer", now=old).token
    with pytest.raises(UnauthorizedError):
        decode_access_token(settings, token)


def test_token_signed_with_other_key_rejected() -> None:
    token = create_access_token(make_settings(), user_id="u1", role="admin").token
    other = make_settings(jwt_secret=SecretStr("o" * 40))
    with pytest.raises(UnauthorizedError):
        decode_access_token(other, token)


@pytest.mark.parametrize("field", ["jwt_audience", "jwt_issuer"])
def test_wrong_audience_or_issuer_rejected(field: str) -> None:
    token = create_access_token(make_settings(), user_id="u1", role="viewer").token
    with pytest.raises(UnauthorizedError):
        decode_access_token(make_settings(**{field: "someone-else"}), token)


def test_alg_none_rejected() -> None:
    settings = make_settings()
    now = datetime.now(UTC)
    forged = jwt.encode(
        {
            "sub": "u1",
            "role": "admin",
            "iat": now,
            "exp": now + timedelta(minutes=5),
            "jti": "x",
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
        },
        key=None,
        algorithm="none",
    )
    with pytest.raises(UnauthorizedError):
        decode_access_token(settings, forged)


def test_missing_required_claim_rejected() -> None:
    settings = make_settings()
    token = jwt.encode(
        {"sub": "u1", "exp": datetime.now(UTC) + timedelta(minutes=5)},
        "s" * 40,
        algorithm=JWT_ALGORITHM,
    )
    with pytest.raises(UnauthorizedError):
        decode_access_token(settings, token)


def test_garbage_token_rejected() -> None:
    with pytest.raises(UnauthorizedError):
        decode_access_token(make_settings(), "not.a.jwt")
