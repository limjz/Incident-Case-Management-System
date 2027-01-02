"""Accounts: creation, manager approval, lockout, first password and session cut-off."""
import re
import secrets
import time

import pytest

from app import auth
from app.db import get_conn, get_login_conn
from tests.conftest import USERNAMES, csrf_from, needs_db

pytestmark = needs_db

FIRST = "first password 123"
OWN = "my own password 456"


@pytest.fixture
def post(client):
    def _post(token: str, path: str, **fields) -> int:
        return client.post(path, data={"csrf_token": token, **fields}, follow_redirects=False).status_code
    return _post


@pytest.fixture
def new_user(login, post, users):
    """new_user(role) -> (id, username), created by the admin through the page."""
    def _new(role: str) -> tuple[int, str]:
        name = f"test.{secrets.token_hex(5)}"
        assert post(login("admin"), "/users", username=name, email=f"{name}@example.com",
                    display_name="Test Person", role=role, password=FIRST, reason="new joiner") == 303
        with get_conn(users["admin"]) as conn:
            return conn.execute("SELECT id FROM users WHERE username = %s", (name,)).fetchone()["id"], name
    return _new


def _try_login(client, username: str, password: str) -> int:
    client.cookies.clear()
    token = csrf_from(client.get("/login").text)
    return client.post("/login", data={"csrf_token": token, "username": username, "password": password},
                       follow_redirects=False).status_code


def _pending(users, user_id: int) -> int:
    with get_conn(users["manager"]) as conn:
        return conn.execute("SELECT id FROM account_requests WHERE target_user_id = %s "
                            "AND status = 'pending'", (user_id,)).fetchone()["id"]


def test_new_analyst_must_replace_the_first_password(client, login, post, new_user):
    _, name = new_user("l1_analyst")
    token = login(name, FIRST)
    for path in ("/dashboard", "/incidents", "/incidents/new"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/password"
    change = {"current_password": FIRST, "new_password": OWN, "confirm_password": OWN}
    assert post(token, "/password", **change | {"current_password": "wrong"}) == 400
    assert post(token, "/password", **change | {"confirm_password": "something else 1"}) == 400
    assert post(token, "/password", **change | {"new_password": "short", "confirm_password": "short"}) == 400
    assert post(token, "/password", **change | {"new_password": FIRST, "confirm_password": FIRST}) == 400
    assert post(token, "/password", **change) == 303
    assert client.get("/incidents", follow_redirects=False).status_code == 200
    assert _try_login(client, name, FIRST) == 401
    assert _try_login(client, name, OWN) == 303


def test_privileged_account_waits_for_a_manager(client, login, post, users, new_user):
    user_id, name = new_user("ir_lead")
    assert _try_login(client, name, FIRST) == 401                 # inactive until approved
    request_id = _pending(users, user_id)
    assert post(login("admin"), f"/approvals/{request_id}", decision="approve") == 403
    token = login("manager")
    assert name in client.get("/approvals").text
    assert post(token, f"/approvals/{request_id}", decision="maybe") == 400
    assert post(token, f"/approvals/{request_id}", decision="approve") == 303
    assert post(token, f"/approvals/{request_id}", decision="approve") == 404      # already decided
    assert _try_login(client, name, FIRST) == 303


def test_role_change_ends_the_session(client, login, post, users, new_user):
    user_id, name = new_user("l1_analyst")
    assert post(login("admin"), f"/users/{user_id}/role", role="ir_lead", reason="promoted") == 303
    assert post(login("admin"), f"/users/{user_id}/role", role="manager", reason="again") == 409
    login(name, FIRST)
    cookie = dict(client.cookies)                                 # still an analyst: not approved yet
    assert client.get("/password", follow_redirects=False).status_code == 200
    assert post(login("manager"), f"/approvals/{_pending(users, user_id)}", decision="approve") == 303
    client.cookies.clear()
    client.cookies.update(cookie)
    r = client.get("/password", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_rejected_request_changes_nothing(client, login, post, users, new_user):
    user_id, name = new_user("admin")
    assert post(login("manager"), f"/approvals/{_pending(users, user_id)}", decision="reject") == 303
    assert _try_login(client, name, FIRST) == 401


def test_deactivate_is_immediate_and_ends_the_session(client, login, post, new_user):
    user_id, name = new_user("l1_analyst")
    login(name, FIRST)
    cookie = dict(client.cookies)
    token = login("admin")
    assert post(token, f"/users/{user_id}/deactivate", reason="left the company") == 303
    assert post(token, f"/users/{user_id}/deactivate", reason="twice") == 409
    client.cookies.clear()
    client.cookies.update(cookie)
    r = client.get("/password", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert _try_login(client, name, FIRST) == 401
    assert post(login("admin"), f"/users/{user_id}/activate", reason="came back") == 303
    assert _try_login(client, name, FIRST) == 303


def test_nobody_manages_their_own_account(client, login, post, users):
    token = login("admin")
    for action in ("deactivate", "activate"):
        assert post(token, f"/users/{users['admin'].id}/{action}", reason="me") == 403
    assert post(token, f"/users/{users['admin'].id}/role", role="manager", reason="me") == 403
    with get_conn(users["manager"]) as conn:                      # and the attempt is on record
        row = conn.execute("SELECT action, outcome FROM audit_log WHERE actor_id = %s "
                           "ORDER BY id DESC LIMIT 1", (users["admin"].id,)).fetchone()
    assert (row["action"], row["outcome"]) == ("database.denied", "denied")
    assert post(login("manager"), "/users", username="x") == 403


def test_duplicate_username_is_refused(login, post):
    assert post(login("admin"), "/users", username=USERNAMES["manager"], email="new@example.com",
                display_name="X", role="l1_analyst", password=FIRST, reason="x") == 409


def test_five_wrong_passwords_lock_the_account(client, new_user, users):
    user_id, name = new_user("l1_analyst")
    for _ in range(5):
        assert _try_login(client, name, "wrong password") == 401
    assert _try_login(client, name, FIRST) == 401                 # locked, even with the right one
    with get_login_conn() as conn:
        assert conn.execute("SELECT is_locked FROM auth_lookup(%s)", (name,)).fetchone()["is_locked"]
    with get_conn(users["manager"]) as conn:
        assert conn.execute("SELECT count(*) AS n FROM audit_log WHERE action = 'auth.login_failed' "
                            "AND target_id = %s", (user_id,)).fetchone()["n"] == 6


def _login_error(client, username: str, password: str) -> str:
    client.cookies.clear()
    token = csrf_from(client.get("/login").text)
    r = client.post("/login", data={"csrf_token": token, "username": username, "password": password},
                    follow_redirects=False)
    assert r.status_code == 401
    return re.search(r'role="alert">([^<]*)', r.text)[1]


def test_lock_message_is_the_same_for_real_and_unknown_usernames(client, new_user, monkeypatch):
    _, name = new_user("l1_analyst")
    real = [_login_error(client, name, "wrong password") for _ in range(6)]
    unknown = f"nobody.{secrets.token_hex(5)}"                     # the count outlives this test
    fake = [_login_error(client, unknown, "wrong password") for _ in range(6)]
    assert real == fake
    assert set(real[:4]) == {auth.LOGIN_ERROR} and "Try again in 15 minutes" in real[4]
    assert _login_error(client, name, FIRST) == real[4]           # the right password changes nothing
    clock = time.monotonic
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock() + auth.LOCK_SECONDS - 30)
    assert "Try again in 1 minute." in _login_error(client, name, "wrong password")
    monkeypatch.setattr(auth.time, "monotonic", lambda: clock() + auth.LOCK_SECONDS + 1)
    assert _login_error(client, name, "wrong password") == auth.LOGIN_ERROR


def test_a_login_resets_the_lock_message_count(client, new_user):
    _, name = new_user("l1_analyst")
    for _ in range(4):
        _login_error(client, name, "wrong password")
    assert _try_login(client, name, FIRST) == 303
    assert _login_error(client, name, "wrong password") == auth.LOGIN_ERROR


def test_lock_message_memory_is_limited(monkeypatch):
    monkeypatch.setattr(auth, "_attempts", {})
    monkeypatch.setattr(auth, "_MAX_TRACKED", 10)
    for i in range(25):
        auth._failure_message(f"name{i}")
    assert len(auth._attempts) == 10


def test_users_page_never_shows_secrets(client, login, new_user):
    new_user("l1_analyst")
    login("admin")
    page = client.get("/users").text
    assert "$argon2" not in page and FIRST not in page and "must_change" not in page
    assert re.search(r"Your account", page)
