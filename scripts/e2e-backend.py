"""Real-backend harness for the browser tests (frontend/e2e, project "real-backend").

Runs the REAL FastAPI app against a THROWAWAY MongoDB and seeds disposable test accounts. It is
the established safe procedure for real-database tests (see scripts/test-mongo.sh): nothing here
can reach the Compose stack or a real database.

Safety rules enforced in code:
  * TEST_MONGODB_URI must point at loopback (127.0.0.1 / localhost) and must not be the Compose
    database; the database name is always ``soclite_e2e_<random>`` and is dropped on exit.
  * Settings are built explicitly with ``_env_file=None``: no .env file is read.
  * The JWT secret and every password are random per run and never printed. Credentials go to a
    0600 file (E2E_CREDENTIALS_FILE) that the browser tests read; it is deleted on exit.
  * Rate limiting and lockout stay ON. Only the per-IP login/refresh ceilings are raised so a
    whole browser suite from one address is not throttled (the lockout still applies: 5 failures).

Usage (see scripts/e2e-real-backend.sh, which wraps this):
  TEST_MONGODB_URI=mongodb://127.0.0.1:27018 E2E_CREDENTIALS_FILE=/tmp/x.json \
  E2E_WEB_ORIGIN=http://localhost:5174 backend/.venv/bin/python scripts/e2e-backend.py
"""

import json
import os
import secrets
import signal
import stat
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

import uvicorn
from pydantic import SecretStr
from pymongo import MongoClient

from app.core.config import Environment, Settings
from app.core.security import hash_password
from app.main import create_app

# key -> (username, role). Distinct accounts so tests never interfere with each other.
USERS: dict[str, tuple[str, str]] = {
    "viewer": ("e2e-viewer", "viewer"),
    "analyst": ("e2e-analyst", "analyst"),
    "analyst2": ("e2e-analyst-2", "analyst"),
    "admin": ("e2e-admin", "admin"),
    "expiry_analyst": ("e2e-expiry-analyst", "analyst"),
    "expiry_admin": ("e2e-expiry-admin", "admin"),
    "lockme": ("e2e-lockme", "analyst"),
}


def main() -> None:
    uri = os.environ.get("TEST_MONGODB_URI", "")
    host = urlparse(uri).hostname
    if host not in {"127.0.0.1", "localhost"}:
        sys.exit("refusing to run: TEST_MONGODB_URI must be a loopback throwaway MongoDB")
    creds_path = os.environ.get("E2E_CREDENTIALS_FILE")
    origin = os.environ.get("E2E_WEB_ORIGIN", "http://localhost:5174")
    port = int(os.environ.get("E2E_API_PORT", "8100"))
    if not creds_path:
        sys.exit("E2E_CREDENTIALS_FILE is required")

    db_name = f"soclite_e2e_{uuid.uuid4().hex[:10]}"
    passwords = {key: secrets.token_urlsafe(18) for key in USERS}
    with MongoClient[dict[str, Any]](uri, serverSelectionTimeoutMS=3000) as client:
        client[db_name].users.insert_many(
            [
                {
                    "email": f"{name}@example.com",
                    "username": name,
                    "password_hash": hash_password(passwords[key]),
                    "role": role,
                    "is_active": True,
                    "failed_login_count": 0,
                    "locked_until": None,
                    "created_at": datetime.now(UTC),
                    "last_login_at": None,
                }
                for key, (name, role) in USERS.items()
            ]
        )

    fd = os.open(creds_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(fd, "w") as handle:
        json.dump(
            {
                key: {"username": name, "role": role, "password": passwords[key]}
                for key, (name, role) in USERS.items()
            },
            handle,
        )

    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        environment=Environment.DEVELOPMENT,
        log_json=True,
        log_level="WARNING",
        cors_allowed_origins=[origin],
        mongodb_uri=SecretStr(uri),
        mongodb_db=db_name,
        jwt_secret=SecretStr(secrets.token_urlsafe(48)),
        refresh_cookie_secure=False,  # plain-HTTP loopback only
        login_rate_limit_per_minute=600,
        refresh_rate_limit_per_minute=600,
        detection_interval_seconds=0,
        ml_enabled=False,
    )
    # uvicorn re-raises SIGTERM/SIGINT after its own shutdown, which would skip the cleanup below
    # (leaving a database behind). Turn the signal into a normal exit so `finally` always runs.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    print(f"e2e backend: 127.0.0.1:{port}, database {db_name}, origin {origin}", flush=True)
    try:
        uvicorn.run(create_app(settings), host="127.0.0.1", port=port, log_level="warning")
    finally:
        with MongoClient[dict[str, Any]](uri, serverSelectionTimeoutMS=3000) as client:
            client.drop_database(db_name)
        Path(creds_path).unlink(missing_ok=True)


if __name__ == "__main__":
    main()
