"""Password hashing (Argon2id), password policy and access-token (JWT) helpers.

Nothing here touches the database or logs secrets. Tokens carry ``sub``, ``role``, ``exp``,
``iat``, ``jti``, ``iss`` and ``aud``; the algorithm is pinned on decode (no ``none``/RS
confusion). The database stays authoritative for role and active state on every request.
"""

import asyncio
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import Settings
from app.core.errors import UnauthorizedError

JWT_ALGORITHM = "HS256"
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128  # bounds Argon2 work per request

_hasher = PasswordHash((Argon2Hasher(),))  # Argon2id by default
# Verified against when the user does not exist, so timing doesn't reveal valid usernames.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

# Small bundled deny-list (security.md). Compared case-insensitively.
_COMMON_PASSWORDS = frozenset(
    {
        "password1234",
        "passwordpassword",
        "123456789012",
        "1234567890123",
        "qwertyuiop12",
        "qwertyuiopas",
        "letmein12345",
        "administrator",
        "adminadminadmin",
        "welcome12345",
        "iloveyou1234",
        "changeme1234",
        "p@ssw0rd1234",
        "password123!",
        "passw0rd1234",
        "socliteadmin",
        "soc-lite-admin",
    }
)


def validate_password_policy(password: str, *, username: str | None = None) -> None:
    """Raise ``ValueError`` (message safe to return to the user) if the password is weak."""
    if len(password) < MIN_PASSWORD_LENGTH:
        msg = f"password must be at least {MIN_PASSWORD_LENGTH} characters"
        raise ValueError(msg)
    if len(password) > MAX_PASSWORD_LENGTH:
        msg = f"password must be at most {MAX_PASSWORD_LENGTH} characters"
        raise ValueError(msg)
    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS or len(set(lowered)) < 4:
        msg = "password is too common or too simple"
        raise ValueError(msg)
    if username and username.lower() in lowered:
        msg = "password must not contain the username"
        raise ValueError(msg)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Constant-work verification; ``None`` hash (unknown user) burns a dummy verify."""
    if password_hash is None:
        _hasher.verify(password, _DUMMY_HASH)
        return False
    return _hasher.verify(password, password_hash)


async def hash_password_async(password: str) -> str:
    """Argon2 is deliberately slow; keep it off the event loop."""
    return await asyncio.to_thread(hash_password, password)


async def verify_password_async(password: str, password_hash: str | None) -> bool:
    return await asyncio.to_thread(verify_password, password, password_hash)


@dataclass(frozen=True, slots=True)
class AccessToken:
    token: str
    expires_at: datetime
    jti: str


@dataclass(frozen=True, slots=True)
class TokenClaims:
    user_id: str
    role: str
    jti: str
    issued_at: datetime
    expires_at: datetime


def create_access_token(
    settings: Settings, *, user_id: str, role: str, now: datetime | None = None
) -> AccessToken:
    assert settings.jwt_secret is not None  # noqa: S101 - guaranteed by Settings validation
    issued = now or datetime.now(UTC)
    expires = issued + timedelta(minutes=settings.access_token_ttl_minutes)
    jti = secrets.token_hex(16)
    token = jwt.encode(
        {
            "sub": user_id,
            "role": role,
            "iat": issued,
            "exp": expires,
            "jti": jti,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
        },
        settings.jwt_secret.get_secret_value(),
        algorithm=JWT_ALGORITHM,
    )
    return AccessToken(token=token, expires_at=expires, jti=jti)


def decode_access_token(settings: Settings, token: str) -> TokenClaims:
    """Validate signature, expiry, issuer and audience. Any failure is a generic 401."""
    assert settings.jwt_secret is not None  # noqa: S101
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret.get_secret_value(),
            algorithms=[JWT_ALGORITHM],
            audience=settings.jwt_audience,
            issuer=settings.jwt_issuer,
            options={"require": ["exp", "iat", "sub", "jti", "iss", "aud"]},
        )
    except jwt.PyJWTError:
        raise UnauthorizedError("Invalid or expired token.") from None
    sub, role, jti = payload.get("sub"), payload.get("role"), payload.get("jti")
    if not (isinstance(sub, str) and isinstance(role, str) and isinstance(jti, str)):
        raise UnauthorizedError("Invalid or expired token.")
    iat = payload.get("iat")
    if not isinstance(iat, int | float):
        raise UnauthorizedError("Invalid or expired token.")
    exp = payload.get("exp")
    if not isinstance(exp, int | float):
        raise UnauthorizedError("Invalid or expired token.")
    return TokenClaims(
        user_id=sub,
        role=role,
        jti=jti,
        issued_at=datetime.fromtimestamp(iat, UTC),
        expires_at=datetime.fromtimestamp(exp, UTC),
    )
