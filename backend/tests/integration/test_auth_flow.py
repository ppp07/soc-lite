"""Authentication, RBAC, user management and audit trail against a real MongoDB."""

from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.core.config import Settings
from app.main import create_app
from tests.integration.helpers import API, PASSWORD, Seeder, bearer, login

pytestmark = pytest.mark.mongo

# --- login / token -----------------------------------------------------------------------


def test_login_returns_short_lived_token_and_profile(db_client: TestClient, seed: Seeder) -> None:
    seed.user("alice", "analyst")
    response = login(db_client, "alice")
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 900
    assert body["user"]["username"] == "alice"
    assert body["user"]["role"] == "analyst"
    assert "password" not in response.text
    me = db_client.get(
        f"{API}/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"}
    )
    assert me.status_code == 200
    assert me.json()["username"] == "alice"
    assert "password_hash" not in me.text


def test_login_username_is_case_insensitive(db_client: TestClient, seed: Seeder) -> None:
    seed.user("alice")
    assert login(db_client, " ALICE ").status_code == 200


def test_login_failures_are_indistinguishable(db_client: TestClient, seed: Seeder) -> None:
    seed.user("alice")
    seed.user("dormant", active=False)
    bodies = []
    for username, password in [
        ("alice", "wrong password here"),
        ("nobody", PASSWORD),
        ("dormant", PASSWORD),
    ]:
        response = login(db_client, username, password)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
        body = response.json()
        body.pop("request_id")
        bodies.append(body)
    assert bodies[0] == bodies[1] == bodies[2]


def test_account_locks_after_repeated_failures_even_for_correct_password(
    db_client: TestClient, seed: Seeder
) -> None:
    seed.user("alice")
    for _ in range(5):
        assert login(db_client, "alice", "wrong password here").status_code == 401
    assert login(db_client, "alice").status_code == 401  # locked: correct password refused
    assert seed.audit(action="auth.lockout")
    assert seed.user_doc("alice")["locked_until"] is not None


def test_successful_login_resets_failure_counter(db_client: TestClient, seed: Seeder) -> None:
    seed.user("alice")
    for _ in range(3):
        login(db_client, "alice", "wrong password here")
    assert login(db_client, "alice").status_code == 200
    assert seed.user_doc("alice")["failed_login_count"] == 0


def test_login_is_rate_limited_per_client(db_settings: Settings) -> None:
    settings = db_settings.model_copy(update={"login_rate_limit_per_minute": 3})
    with TestClient(create_app(settings), raise_server_exceptions=False) as client:
        codes = [login(client, "nobody", "irrelevant-password").status_code for _ in range(5)]
    assert codes[:3] == [401, 401, 401]
    assert codes[3:] == [429, 429]


def test_login_rejects_unknown_fields_and_oversize_password(db_client: TestClient) -> None:
    response = db_client.post(
        f"{API}/auth/login", json={"username": "a", "password": "b", "role": "admin"}
    )
    assert response.status_code == 422
    assert login(db_client, "alice", "p" * 5000).status_code == 422


# --- token validation --------------------------------------------------------------------


def test_missing_or_malformed_credentials_are_401(db_client: TestClient) -> None:
    for headers in [{}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic abc"}]:
        response = db_client.get(f"{API}/auth/me", headers=headers)
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


def test_expired_and_forged_tokens_rejected(
    db_client: TestClient, db_settings: Settings, seed: Seeder
) -> None:
    user_id = seed.user("alice", "admin")
    secret = db_settings.jwt_secret
    assert secret is not None
    now = datetime.now(UTC)

    def forge(key: str, exp: timedelta, role: str = "admin") -> dict[str, str]:
        token = jwt.encode(
            {
                "sub": user_id,
                "role": role,
                "iat": now - timedelta(hours=2),
                "exp": now + exp,
                "jti": "t",
                "iss": db_settings.jwt_issuer,
                "aud": db_settings.jwt_audience,
            },
            key,
            algorithm="HS256",
        )
        return {"Authorization": f"Bearer {token}"}

    good_key = secret.get_secret_value()
    assert (
        db_client.get(f"{API}/auth/me", headers=forge(good_key, timedelta(minutes=5))).status_code
        == 200
    )
    assert (
        db_client.get(f"{API}/auth/me", headers=forge(good_key, -timedelta(minutes=1))).status_code
        == 401
    )
    assert (
        db_client.get(f"{API}/auth/me", headers=forge("x" * 40, timedelta(minutes=5))).status_code
        == 401
    )


def test_deactivated_user_token_stops_working_immediately(
    db_client: TestClient, seed: Seeder
) -> None:
    seed.user("root", "admin")
    victim_id = seed.user("victim", "viewer")
    admin, victim = bearer(db_client, "root"), bearer(db_client, "victim")
    assert db_client.get(f"{API}/auth/me", headers=victim).status_code == 200
    patch = db_client.patch(f"{API}/users/{victim_id}", json={"is_active": False}, headers=admin)
    assert patch.status_code == 200
    assert db_client.get(f"{API}/auth/me", headers=victim).status_code == 401


def test_role_in_token_is_not_trusted(db_client: TestClient, seed: Seeder) -> None:
    seed.user("root", "admin")
    seed.user("low", "viewer")
    token = bearer(db_client, "low")
    # Even though the token was issued as viewer, authority comes from the database.
    assert db_client.get(f"{API}/users", headers=token).status_code == 403


# --- RBAC matrix -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("role", "expected"),
    [(None, 401), ("viewer", 403), ("analyst", 403), ("admin", 200)],
)
def test_user_listing_role_matrix(
    db_client: TestClient, seed: Seeder, role: str | None, expected: int
) -> None:
    headers: dict[str, str] = {}
    if role:
        seed.user("someone", role)
        headers = bearer(db_client, "someone")
    assert db_client.get(f"{API}/users", headers=headers).status_code == expected


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/users"),
        ("POST", "/users"),
        ("GET", "/users/507f1f77bcf86cd799439011"),
        ("PATCH", "/users/507f1f77bcf86cd799439011"),
        ("GET", "/auth/me"),
    ],
)
def test_protected_routes_reject_anonymous(db_client: TestClient, method: str, path: str) -> None:
    assert db_client.request(method, f"{API}{path}", json={}).status_code == 401


def test_denied_access_is_audited(db_client: TestClient, seed: Seeder) -> None:
    seed.user("low", "viewer")
    db_client.get(f"{API}/users", headers=bearer(db_client, "low"))
    [entry] = seed.audit(action="authz.denied")
    assert entry["actor_role"] == "viewer"
    assert entry["outcome"] == "denied"
    assert entry["request_id"]


# --- user management ---------------------------------------------------------------------


def test_admin_creates_user_who_can_then_log_in(db_client: TestClient, seed: Seeder) -> None:
    seed.user("root", "admin")
    admin = bearer(db_client, "root")
    created = db_client.post(
        f"{API}/users",
        json={
            "email": "Bob@Example.com",
            "username": "Bob",
            "password": PASSWORD,
            "role": "analyst",
        },
        headers=admin,
    )
    assert created.status_code == 201
    body = created.json()
    assert (body["email"], body["username"], body["role"]) == ("bob@example.com", "bob", "analyst")
    assert "password" not in created.text
    assert login(db_client, "bob").status_code == 200
    stored = seed.user_doc("bob")
    assert stored["password_hash"].startswith("$argon2id$")
    assert PASSWORD not in str(stored)
    assert seed.audit(action="user.create")


def test_create_user_validation(db_client: TestClient, seed: Seeder) -> None:
    seed.user("root", "admin")
    admin = bearer(db_client, "root")
    base = {"email": "x@example.com", "username": "xavier", "password": PASSWORD}
    bad_payloads = [
        {**base, "password": "short"},
        {**base, "password": "password1234"},
        {**base, "username": "x"},
        {**base, "username": "has space"},
        {**base, "email": "not-an-email"},
        {**base, "role": "superuser"},
        {**base, "is_active": False},  # unknown field: mass assignment blocked
        {**base, "username": {"$ne": ""}},
    ]
    for payload in bad_payloads:
        assert db_client.post(f"{API}/users", json=payload, headers=admin).status_code == 422, (
            payload
        )


def test_duplicate_user_is_conflict(db_client: TestClient, seed: Seeder) -> None:
    seed.user("root", "admin")
    admin = bearer(db_client, "root")
    payload = {"email": "dup@example.com", "username": "dup", "password": PASSWORD}
    assert db_client.post(f"{API}/users", json=payload, headers=admin).status_code == 201
    assert db_client.post(f"{API}/users", json=payload, headers=admin).status_code == 409
    other_email = {**payload, "email": "other@example.com"}
    assert db_client.post(f"{API}/users", json=other_email, headers=admin).status_code == 409


def test_role_change_password_change_and_audit(db_client: TestClient, seed: Seeder) -> None:
    seed.user("root", "admin")
    target = seed.user("bob", "viewer")
    admin = bearer(db_client, "root")
    new_password = "another long passphrase 42"
    response = db_client.patch(
        f"{API}/users/{target}", json={"role": "analyst", "password": new_password}, headers=admin
    )
    assert response.status_code == 200
    assert response.json()["role"] == "analyst"
    assert login(db_client, "bob").status_code == 401  # old password dead
    assert login(db_client, "bob", new_password).status_code == 200
    assert seed.audit(action="user.role_change")
    assert seed.audit(action="user.password_change")
    for entry in seed.audit():
        assert new_password not in str(entry)
        assert PASSWORD not in str(entry)


def test_email_change_preserves_account_and_is_audited(db_client: TestClient, seed: Seeder) -> None:
    root_id = seed.user("root", "admin")
    seed.user("bob", "viewer")
    admin = bearer(db_client, "root")
    response = db_client.patch(
        f"{API}/users/{root_id}", json={"email": " New.Admin@Example.com "}, headers=admin
    )
    assert response.status_code == 200
    body = response.json()
    assert body["email"] == "new.admin@example.com"
    assert body["role"] == "admin"
    assert body["is_active"] is True
    assert login(db_client, "root").status_code == 200  # password unchanged
    assert db_client.get(f"{API}/auth/me", headers=admin).status_code == 200  # token still valid
    assert seed.audit(action="user.email_change")
    assert not seed.audit(action="user.password_change")
    users = db_client.get(f"{API}/users", headers=admin).json()["items"]
    bob_email = next(u["email"] for u in users if u["username"] == "bob")
    duplicate = db_client.patch(f"{API}/users/{root_id}", json={"email": bob_email}, headers=admin)
    assert duplicate.status_code == 409
    invalid = db_client.patch(f"{API}/users/{root_id}", json={"email": "nope"}, headers=admin)
    assert invalid.status_code == 422


def test_admin_cannot_demote_self_or_remove_last_admin(db_client: TestClient, seed: Seeder) -> None:
    root_id = seed.user("root", "admin")
    admin = bearer(db_client, "root")
    for change in ({"role": "viewer"}, {"is_active": False}):
        response = db_client.patch(f"{API}/users/{root_id}", json=change, headers=admin)
        assert response.status_code == 409
    # With a second admin, demoting the *other* admin is allowed; the last one is not.
    other_id = seed.user("root2", "admin")
    assert (
        db_client.patch(
            f"{API}/users/{other_id}", json={"role": "viewer"}, headers=admin
        ).status_code
        == 200
    )


def test_malformed_and_unknown_user_ids_are_404(db_client: TestClient, seed: Seeder) -> None:
    seed.user("root", "admin")
    admin = bearer(db_client, "root")
    for user_id in ["not-an-id", "507f1f77bcf86cd799439011", "%7B%22%24ne%22%3A1%7D"]:
        assert db_client.get(f"{API}/users/{user_id}", headers=admin).status_code == 404


def test_login_audit_trail_has_no_secrets(db_client: TestClient, seed: Seeder) -> None:
    seed.user("alice")
    login(db_client, "alice", "wrong password here")
    login(db_client, "alice")
    assert seed.audit(action="auth.login.failure")
    assert seed.audit(action="auth.login.success")
    dump = str(seed.audit())
    assert "wrong password here" not in dump
    assert PASSWORD not in dump
    assert "$argon2" not in dump


def test_no_public_registration_route(db_client: TestClient) -> None:
    for path in ["/auth/register", "/register", "/users/register"]:
        assert db_client.post(f"{API}{path}", json={}).status_code in {404, 405}


def test_jwt_secret_never_in_responses(
    db_client: TestClient, db_settings: Settings, seed: Seeder
) -> None:
    seed.user("alice")
    secret = db_settings.jwt_secret
    assert isinstance(secret, SecretStr)
    response = login(db_client, "alice")
    assert secret.get_secret_value() not in response.text


def test_inactive_admin_can_be_demoted_when_one_active_admin_remains(
    db_client: TestClient, seed: Seeder
) -> None:
    seed.user("root", "admin")
    dormant = seed.user("dormant", "admin", active=False)
    admin = bearer(db_client, "root")
    response = db_client.patch(f"{API}/users/{dormant}", json={"role": "viewer"}, headers=admin)
    assert response.status_code == 200


def test_last_active_admin_still_protected_from_other_admin_path(
    db_client: TestClient, seed: Seeder
) -> None:
    seed.user("root", "admin")
    other = seed.user("other", "admin")
    admin_other = bearer(db_client, "other")
    root_id = str(seed.user_doc("root")["_id"])
    # other deactivates root (allowed: other stays active) ...
    assert (
        db_client.patch(
            f"{API}/users/{root_id}", json={"is_active": False}, headers=admin_other
        ).status_code
        == 200
    )
    # ... but then cannot touch the final active admin (itself or anyone else)
    assert (
        db_client.patch(
            f"{API}/users/{other}", json={"role": "viewer"}, headers=admin_other
        ).status_code
        == 409
    )


def test_concurrent_logins_hash_off_event_loop(db_client: TestClient, seed: Seeder) -> None:
    from concurrent.futures import ThreadPoolExecutor

    seed.user("alice")
    with ThreadPoolExecutor(4) as pool:
        codes = list(pool.map(lambda _: login(db_client, "alice").status_code, range(4)))
    assert codes == [200] * 4


def test_password_change_invalidates_previously_issued_tokens(
    db_client: TestClient, seed: Seeder
) -> None:
    import time

    seed.user("root", "admin")
    target = seed.user("bob", "viewer")
    admin = bearer(db_client, "root")
    old = bearer(db_client, "bob")
    assert db_client.get(f"{API}/auth/me", headers=old).status_code == 200
    time.sleep(1.1)  # JWT iat has 1-second resolution
    new_password = "another long passphrase 42"
    patch = db_client.patch(f"{API}/users/{target}", json={"password": new_password}, headers=admin)
    assert patch.status_code == 200
    assert db_client.get(f"{API}/auth/me", headers=old).status_code == 401
    time.sleep(1.1)  # a token minted within the same second as the change is rejected too
    fresh = login(db_client, "bob", new_password)
    assert fresh.status_code == 200
    headers = {"Authorization": f"Bearer {fresh.json()['access_token']}"}
    assert db_client.get(f"{API}/auth/me", headers=headers).status_code == 200


def test_concurrent_cross_demotion_never_leaves_zero_admins(
    db_client: TestClient, seed: Seeder
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    a_id, b_id = seed.user("admin-a", "admin"), seed.user("admin-b", "admin")
    ha, hb = bearer(db_client, "admin-a"), bearer(db_client, "admin-b")

    def demote(args: tuple[str, dict[str, str]]) -> int:
        target, headers = args
        return int(
            db_client.patch(
                f"{API}/users/{target}", json={"is_active": False}, headers=headers
            ).status_code
        )

    with ThreadPoolExecutor(2) as pool:
        codes = list(pool.map(demote, [(b_id, ha), (a_id, hb)]))
    # Whatever the interleaving, at least one admin must remain active.
    survivor = ha if codes[1] == 409 or codes == [409, 409] else hb
    users = db_client.get(f"{API}/users", headers=survivor)
    if users.status_code != 200:  # the caller itself was deactivated; use the other admin
        survivor = hb if survivor is ha else ha
        users = db_client.get(f"{API}/users", headers=survivor)
    assert users.status_code == 200
    active_admins = [u for u in users.json()["items"] if u["role"] == "admin" and u["is_active"]]
    assert len(active_admins) >= 1


def test_reactivation_is_audited_and_does_not_resurrect_old_tokens(
    db_client: TestClient, seed: Seeder
) -> None:
    import time

    seed.user("root", "admin")
    target = seed.user("bob", "viewer")
    admin = bearer(db_client, "root")
    old = bearer(db_client, "bob")
    time.sleep(1.1)
    assert (
        db_client.patch(
            f"{API}/users/{target}", json={"is_active": False}, headers=admin
        ).status_code
        == 200
    )
    time.sleep(1.1)
    assert (
        db_client.patch(
            f"{API}/users/{target}", json={"is_active": True}, headers=admin
        ).status_code
        == 200
    )
    assert db_client.get(f"{API}/auth/me", headers=old).status_code == 401  # pre-deactivation token
    assert seed.audit(action="user.deactivate")
    assert seed.audit(action="user.reactivate")
    assert login(db_client, "bob").status_code == 200
