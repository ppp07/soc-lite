"""Persistent authentication (ADR-0004 / ADR-0011) against a real MongoDB."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from fastapi.testclient import TestClient
from pymongo import MongoClient

from app.cli import reset_admin_password
from app.core.config import Settings, get_settings
from app.core.security import decode_access_token
from tests.integration.helpers import API, PASSWORD, Seeder, login

pytestmark = pytest.mark.mongo

COOKIE = "soc_refresh"
ORIGIN = "http://localhost:5173"
CSRF = {"Origin": ORIGIN, "X-Requested-With": "soc-lite"}


class Sessions:
    """Drives the cookie flow explicitly (the client's own cookie jar is not used)."""

    def __init__(self, client: TestClient, uri: str, db: str) -> None:
        self.client, self._uri, self._db = client, uri, db

    def login(self, username: str) -> str:
        response = login(self.client, username)
        assert response.status_code == 200, response.text
        value = response.cookies[COOKIE]
        self.client.cookies.clear()
        return str(value)

    def refresh(self, cookie: str | None, headers: dict[str, str] | None = None) -> Any:
        h = dict(CSRF if headers is None else headers)
        if cookie is not None:
            h["Cookie"] = f"{COOKIE}={cookie}"
        return self.client.post(f"{API}/auth/refresh", headers=h)

    def logout(self, cookie: str | None, headers: dict[str, str] | None = None) -> Any:
        h = dict(CSRF if headers is None else headers)
        if cookie is not None:
            h["Cookie"] = f"{COOKIE}={cookie}"
        return self.client.post(f"{API}/auth/logout", headers=h)

    def docs(self, **query: Any) -> list[dict[str, Any]]:
        with MongoClient[dict[str, Any]](self._uri) as c:
            return list(c[self._db].refresh_tokens.find(query))

    def update(self, token: str, changes: dict[str, Any]) -> None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        with MongoClient[dict[str, Any]](self._uri) as c:
            result = c[self._db].refresh_tokens.update_one(
                {"token_hash": digest}, {"$set": changes}
            )
            assert result.matched_count == 1


@pytest.fixture
def sessions(db_client: TestClient, seed: Seeder, mongo_uri: str, db_name: str) -> Sessions:
    seed.user("alice", "analyst")
    return Sessions(db_client, mongo_uri, db_name)


def access_ok(client: TestClient, response: Any) -> bool:
    token = response.json()["access_token"]
    me = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"})
    return bool(me.status_code == 200 and me.json()["username"] == "alice")


# --- cookie attributes and storage -------------------------------------------------------


def test_login_sets_scoped_httponly_strict_cookie(db_client: TestClient, seed: Seeder) -> None:
    seed.user("alice")
    response = login(db_client, "alice")
    header = response.headers["set-cookie"]
    lowered = header.lower()
    assert header.startswith(f"{COOKIE}=")
    assert "httponly" in lowered
    assert "samesite=strict" in lowered
    assert "path=/api/v1/auth" in lowered
    assert "max-age=28800" in lowered  # 8 h idle window
    assert "secure" not in lowered  # test environment: plain-http localhost works
    assert response.headers["cache-control"] == "no-store"
    assert COOKIE not in response.text  # never in the body
    assert "refresh" not in response.json()


def test_only_the_sha256_hash_is_stored(sessions: Sessions) -> None:
    raw = sessions.login("alice")
    assert len(raw) >= 43  # 256 bits, url-safe base64
    (doc,) = sessions.docs()
    assert doc["token_hash"] == hashlib.sha256(raw.encode()).hexdigest()
    assert raw not in str(doc)
    assert doc["family_started_at"]
    assert doc["absolute_expires_at"] > doc["idle_expires_at"]
    delta = doc["absolute_expires_at"] - doc["family_started_at"]
    assert delta == timedelta(days=30)


def test_refresh_tokens_are_unique_per_login(sessions: Sessions) -> None:
    assert sessions.login("alice") != sessions.login("alice")
    assert len({d["family_id"] for d in sessions.docs()}) == 2


# --- rotation -----------------------------------------------------------------------------


def test_refresh_rotates_and_issues_working_access_token(sessions: Sessions) -> None:
    first = sessions.login("alice")
    response = sessions.refresh(first)
    assert response.status_code == 200, response.text
    second = response.cookies[COOKIE]
    assert second != first
    assert access_ok(sessions.client, response)
    assert response.json()["expires_in"] == 900
    docs = sessions.docs()
    assert len(docs) == 2
    assert len({d["family_id"] for d in docs}) == 1
    assert len({d["absolute_expires_at"] for d in docs}) == 1  # the 30-day cap never extends
    used = [d for d in docs if d["used_at"] is not None]
    assert len(used) == 1
    assert sessions.refresh(second).status_code == 200  # the chain continues


def test_cookie_max_age_never_outlives_the_absolute_limit(sessions: Sessions) -> None:
    raw = sessions.login("alice")
    soon = datetime.now(UTC) + timedelta(hours=2)
    sessions.update(raw, {"absolute_expires_at": soon})
    response = sessions.refresh(raw)
    assert response.status_code == 200
    max_age = int(response.headers["set-cookie"].lower().split("max-age=")[1].split(";")[0])
    assert 7000 <= max_age <= 7200


# --- expiry -------------------------------------------------------------------------------


def test_idle_expiry_after_eight_hours(sessions: Sessions) -> None:
    raw = sessions.login("alice")
    sessions.update(raw, {"idle_expires_at": datetime.now(UTC) - timedelta(seconds=1)})
    response = sessions.refresh(raw)
    assert response.status_code == 401
    assert "max-age=0" in response.headers["set-cookie"].lower()  # dead cookie cleared
    assert sessions.docs(revoked_at=None)  # expiry alone is not a theft signal


def test_absolute_expiry_after_thirty_days(sessions: Sessions) -> None:
    raw = sessions.login("alice")
    sessions.update(raw, {"absolute_expires_at": datetime.now(UTC) - timedelta(seconds=1)})
    assert sessions.refresh(raw).status_code == 401


def test_idle_window_slides_but_is_capped_by_absolute(sessions: Sessions) -> None:
    raw = sessions.login("alice")
    sessions.update(raw, {"absolute_expires_at": datetime.now(UTC) + timedelta(minutes=30)})
    assert sessions.refresh(raw).status_code == 200
    newest = max(sessions.docs(), key=lambda d: d["created_at"])
    assert newest["idle_expires_at"] <= newest["absolute_expires_at"]


# --- invalid presentation -----------------------------------------------------------------


@pytest.mark.parametrize("cookie", [None, "", "garbage", "A" * 43])
def test_missing_or_unknown_cookie_is_401_and_cleared(
    sessions: Sessions, cookie: str | None
) -> None:
    response = sessions.refresh(cookie)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert "max-age=0" in response.headers["set-cookie"].lower()
    assert "refresh" not in response.text.lower() or "expired" in response.text.lower()


# --- CSRF ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {},  # nothing at all
        {"Origin": ORIGIN},  # no custom header
        {"X-Requested-With": "soc-lite"},  # no Origin
        {"Origin": "https://evil.example", "X-Requested-With": "soc-lite"},
        {"Origin": ORIGIN, "X-Requested-With": "XMLHttpRequest"},
        {**CSRF, "Sec-Fetch-Site": "cross-site"},
    ],
)
def test_csrf_protection_blocks_without_consuming_the_token(
    sessions: Sessions, headers: dict[str, str]
) -> None:
    raw = sessions.login("alice")
    assert sessions.refresh(raw, headers).status_code == 403
    assert sessions.logout(raw, headers).status_code == 403
    assert sessions.docs(used_at=None, revoked_at=None)  # untouched: still usable
    assert sessions.refresh(raw).status_code == 200


def test_same_site_fetch_metadata_is_accepted(sessions: Sessions) -> None:
    raw = sessions.login("alice")
    assert sessions.refresh(raw, {**CSRF, "Sec-Fetch-Site": "same-origin"}).status_code == 200


def test_csrf_rejections_are_audited(sessions: Sessions, seed: Seeder) -> None:
    sessions.refresh(sessions.login("alice"), {"Origin": "https://evil.example"})
    (entry,) = seed.audit(action="authz.denied")
    assert entry["details"]["reason"] == "missing_csrf_header"


def test_cors_preflight_allows_the_csrf_header_only_for_listed_origins(
    db_client: TestClient,
) -> None:
    ok = db_client.options(
        f"{API}/auth/refresh",
        headers={
            "Origin": ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-requested-with",
        },
    )
    assert ok.status_code == 200
    assert ok.headers["access-control-allow-credentials"] == "true"
    bad = db_client.options(
        f"{API}/auth/refresh",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "x-requested-with",
        },
    )
    assert bad.status_code == 400


# --- reuse detection and concurrency ------------------------------------------------------


def _age(sessions: Sessions, token: str, seconds: int = 120) -> None:
    sessions.update(token, {"used_at": datetime.now(UTC) - timedelta(seconds=seconds)})


def test_reuse_after_grace_revokes_the_whole_family_and_is_audited(
    sessions: Sessions, seed: Seeder
) -> None:
    first = sessions.login("alice")
    second = sessions.refresh(first).cookies[COOKIE]
    third = sessions.refresh(second).cookies[COOKIE]
    _age(sessions, first)
    stolen = sessions.refresh(first)  # the attacker replays an old token
    assert stolen.status_code == 401
    assert "max-age=0" in stolen.headers["set-cookie"].lower()
    assert sessions.refresh(third).status_code == 401  # the victim's newest token is dead too
    assert not sessions.docs(revoked_at=None)
    assert {d["revoked_reason"] for d in sessions.docs()} == {"reuse_detected"}
    (entry,) = seed.audit(action="auth.refresh.reuse_detected")
    assert entry["outcome"] == "denied"
    assert entry["details"] == {"reason": "reuse"}


def test_reuse_only_affects_its_own_family(sessions: Sessions) -> None:
    a = sessions.login("alice")
    b = sessions.login("alice")  # a second device
    sessions.refresh(a)
    _age(sessions, a)
    assert sessions.refresh(a).status_code == 401
    assert sessions.refresh(b).status_code == 200


def test_second_use_within_grace_is_a_conflict_not_a_revocation(sessions: Sessions) -> None:
    first = sessions.login("alice")
    winner = sessions.refresh(first)
    loser = sessions.refresh(first)
    assert loser.status_code == 409
    assert "set-cookie" not in loser.headers  # must not clobber the winner's new cookie
    assert COOKIE not in loser.text
    assert sessions.refresh(winner.cookies[COOKIE]).status_code == 200  # family intact


def test_truly_concurrent_refreshes_yield_exactly_one_winner(sessions: Sessions) -> None:
    raw = sessions.login("alice")
    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = sorted(r.status_code for r in pool.map(lambda _: sessions.refresh(raw), range(8)))
    assert codes.count(200) == 1
    assert set(codes) <= {200, 409}
    assert len(sessions.docs()) == 2  # one rotation, one new token
    assert not sessions.docs(revoked_at={"$ne": None})


def test_refresh_after_revocation_is_rejected(sessions: Sessions) -> None:
    raw = sessions.login("alice")
    sessions.logout(raw)
    assert sessions.refresh(raw).status_code == 401


# --- logout -------------------------------------------------------------------------------


def test_logout_revokes_family_clears_cookie_and_is_audited(
    sessions: Sessions, seed: Seeder
) -> None:
    first = sessions.login("alice")
    newest = sessions.refresh(first).cookies[COOKIE]
    response = sessions.logout(newest)
    assert response.status_code == 204
    assert "max-age=0" in response.headers["set-cookie"].lower()
    assert not sessions.docs(revoked_at=None)
    assert sessions.refresh(newest).status_code == 401
    (entry,) = seed.audit(action="auth.logout")
    assert entry["details"] == {"had_session": True}


def test_logout_is_idempotent_and_needs_no_session(sessions: Sessions) -> None:
    assert sessions.logout(None).status_code == 204
    assert sessions.logout("garbage").status_code == 204


def test_logout_leaves_other_devices_signed_in(sessions: Sessions) -> None:
    a, b = sessions.login("alice"), sessions.login("alice")
    sessions.logout(a)
    assert sessions.refresh(b).status_code == 200


def test_an_issued_access_token_outlives_logout_until_its_own_expiry(
    sessions: Sessions, db_client: TestClient
) -> None:
    """PINS A KNOWN, DOCUMENTED LIMITATION; it is not a guarantee we want to keep forever.

    Logout revokes the refresh-token FAMILY. Access tokens are stateless (ADR-0004), so one
    that was already issued keeps working until it expires, at most the configured lifetime
    (15 minutes by default). Nothing here is revoked per token, and logout deliberately does not
    touch ``tokens_valid_from`` (that would also sign the user out of every other device; see
    ``test_logout_leaves_other_devices_signed_in``). If this test starts failing because the
    token stopped working after logout, someone strengthened the guarantee: update the
    limitation notes (docs/KNOWN-LIMITATIONS.md, DAY-35 review item 7) in the same change.
    """
    settings: Settings = cast(Any, db_client.app).state.settings  # what this app signs with
    assert settings.access_token_ttl_minutes == 15  # the lifetime the limitation is bounded by
    response = login(db_client, "alice")
    cookie = str(response.cookies[COOKIE])
    token = response.json()["access_token"]
    db_client.cookies.clear()
    assert response.json()["expires_in"] == settings.access_token_ttl_minutes * 60

    assert sessions.logout(cookie).status_code == 204

    # The family is revoked: the cookie can no longer obtain anything.
    assert not sessions.docs(revoked_at=None)
    assert sessions.refresh(cookie).status_code == 401

    # ...but the access token already issued still authorizes, until its own expiry.
    claims = decode_access_token(settings, token)
    assert claims.expires_at - claims.issued_at == timedelta(
        minutes=settings.access_token_ttl_minutes
    )
    remaining = claims.expires_at - datetime.now(UTC)
    assert timedelta(0) < remaining <= timedelta(minutes=settings.access_token_ttl_minutes)
    me = db_client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["username"] == "alice"


# --- revocation triggers ------------------------------------------------------------------


@pytest.fixture
def admin_headers(seed: Seeder, db_client: TestClient) -> dict[str, str]:
    seed.user("root", "admin")
    token = login(db_client, "root").json()["access_token"]
    db_client.cookies.clear()
    return {"Authorization": f"Bearer {token}"}


def _target_id(seed: Seeder) -> str:
    return str(seed.user_doc("alice")["_id"])


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ({"password": "an entirely new passphrase"}, "password_change"),
        ({"role": "viewer"}, "role_change"),
        ({"is_active": False}, "deactivation"),
    ],
)
def test_account_changes_revoke_every_family(
    sessions: Sessions,
    seed: Seeder,
    admin_headers: dict[str, str],
    body: dict[str, Any],
    reason: str,
) -> None:
    a, b = sessions.login("alice"), sessions.login("alice")
    response = sessions.client.patch(
        f"{API}/users/{_target_id(seed)}", json=body, headers=admin_headers
    )
    assert response.status_code == 200, response.text
    assert sessions.refresh(a).status_code == 401
    assert sessions.refresh(b).status_code == 401
    assert {d["revoked_reason"] for d in sessions.docs(user_id=_target_id(seed))} == {reason}
    assert sessions.docs(user_id={"$ne": _target_id(seed)}, revoked_at=None)  # admin untouched
    (entry,) = seed.audit(action="auth.sessions_revoked")
    assert entry["details"] == {"reason": reason, "families": 2}


def test_unrelated_update_keeps_sessions(
    sessions: Sessions, seed: Seeder, admin_headers: dict[str, str]
) -> None:
    raw = sessions.login("alice")
    response = sessions.client.patch(
        f"{API}/users/{_target_id(seed)}", json={"email": "new@example.com"}, headers=admin_headers
    )
    assert response.status_code == 200
    assert sessions.refresh(raw).status_code == 200


def test_reactivation_does_not_resurrect_old_sessions(
    sessions: Sessions, seed: Seeder, admin_headers: dict[str, str]
) -> None:
    raw = sessions.login("alice")
    url = f"{API}/users/{_target_id(seed)}"
    sessions.client.patch(url, json={"is_active": False}, headers=admin_headers)
    sessions.client.patch(url, json={"is_active": True}, headers=admin_headers)
    assert sessions.refresh(raw).status_code == 401
    assert login(sessions.client, "alice").status_code == 200  # but a fresh login works


def test_other_users_sessions_are_untouched(
    sessions: Sessions, seed: Seeder, admin_headers: dict[str, str]
) -> None:
    seed.user("carol", "viewer")
    carol = Sessions.login(sessions, "carol")
    sessions.client.patch(
        f"{API}/users/{_target_id(seed)}", json={"role": "viewer"}, headers=admin_headers
    )
    assert sessions.refresh(carol).status_code == 200


def test_backstop_rejects_family_older_than_tokens_valid_from(
    sessions: Sessions, seed: Seeder
) -> None:
    """Even if an explicit revoke were missed, ``tokens_valid_from`` still kills the family."""
    raw = sessions.login("alice")
    with MongoClient[dict[str, Any]](sessions._uri) as c:
        c[sessions._db].users.update_one(
            {"username": "alice"}, {"$set": {"tokens_valid_from": datetime.now(UTC)}}
        )
    assert sessions.refresh(raw).status_code == 401
    assert not sessions.docs(revoked_at=None)


def test_deactivated_user_cannot_refresh_even_if_family_survived(
    sessions: Sessions,
) -> None:
    raw = sessions.login("alice")
    with MongoClient[dict[str, Any]](sessions._uri) as c:
        c[sessions._db].users.update_one({"username": "alice"}, {"$set": {"is_active": False}})
    assert sessions.refresh(raw).status_code == 401
    assert not sessions.docs(revoked_at=None)


@pytest.mark.anyio
async def test_cli_password_recovery_revokes_admin_sessions(
    db_client: TestClient,
    seed: Seeder,
    sessions: Sessions,
    monkeypatch: pytest.MonkeyPatch,
    mongo_uri: str,
    db_name: str,
) -> None:
    seed.user("root", "admin")
    raw = sessions.login("root")
    monkeypatch.setenv("SOC_MONGODB_URI", mongo_uri)
    monkeypatch.setenv("SOC_MONGODB_DB", db_name)
    get_settings.cache_clear()
    try:
        await reset_admin_password("root", "a brand new recovery passphrase")
    finally:
        get_settings.cache_clear()
    assert sessions.refresh(raw).status_code == 401
    assert {d["revoked_reason"] for d in sessions.docs()} == {"password_recovery"}
    assert login(db_client, "root").status_code == 401  # old password no longer works


# --- audit, limits, indexes ---------------------------------------------------------------


def test_refresh_success_and_failure_are_audited_without_secrets(
    sessions: Sessions, seed: Seeder
) -> None:
    raw = sessions.login("alice")
    rotated = sessions.refresh(raw)
    sessions.refresh("garbage")
    (ok,) = seed.audit(action="auth.refresh.success")
    assert ok["actor_role"] == "analyst"
    (bad,) = seed.audit(action="auth.refresh.failure")
    assert bad["details"] == {"reason": "invalid"}
    everything = str(seed.audit())
    for secret in (raw, rotated.cookies[COOKIE], rotated.json()["access_token"], "garbage"):
        assert secret not in everything


def test_refresh_is_rate_limited(sessions: Sessions) -> None:
    codes = [sessions.refresh("garbage").status_code for _ in range(40)]
    assert codes[0] == 401
    assert codes[-1] == 429


def test_indexes_enforce_hash_uniqueness_and_purge(sessions: Sessions) -> None:
    sessions.login("alice")
    with MongoClient[dict[str, Any]](sessions._uri) as c:
        info = c[sessions._db].refresh_tokens.index_information()
    assert info["token_hash_unique"]["unique"] is True
    assert info["ttl_purge"]["expireAfterSeconds"] == 0


def test_login_response_contract_is_unchanged(db_client: TestClient, seed: Seeder) -> None:
    seed.user("alice")
    body = login(db_client, "alice").json()
    assert set(body) == {"access_token", "token_type", "expires_in", "user"}
    assert PASSWORD not in str(body)
