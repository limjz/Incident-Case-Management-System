"""Shared fixtures. Database tests skip loudly when the local database is unreachable."""
import os
import re

import pytest

from scripts._env import load_env_file

load_env_file()   # same .env the app reads

from app.auth import CurrentUser, authenticate  # noqa: E402
from app.db import close_pools, get_login_conn  # noqa: E402

USERNAMES = {
    "l1_analyst": "l1.analyst",
    "ir_lead": "ir.lead",
    "manager": "manager",
    "admin": "admin",
}
# The seed makes one account per role. Row-level security needs a second analyst and lead
# to prove that one person cannot see another's work, so the tests add these two themselves.
EXTRA_USERS = {"l1_analyst_2": ("l1.analyst2", "l1_analyst"), "ir_lead_2": ("ir.lead2", "ir_lead")}
ROLES = tuple(USERNAMES)


def _check_db() -> str | None:
    try:
        with get_login_conn() as conn:
            conn.execute("SELECT 1")
    except Exception as e:  # any failure means: no usable database
        return (f"LOCAL DATABASE UNREACHABLE ({type(e).__name__}). Start it with "
                "'docker compose up -d db', then 'python -m scripts.init_db' and "
                "'python -m scripts.seed'. These tests did NOT run.")
    finally:
        close_pools()
    return None


DB_PROBLEM = _check_db()
needs_db = pytest.mark.skipif(DB_PROBLEM is not None, reason=DB_PROBLEM or "")


def pytest_terminal_summary(terminalreporter):
    if DB_PROBLEM:
        terminalreporter.section("DATABASE TESTS SKIPPED", sep="!", red=True, bold=True)
        terminalreporter.write_line(DB_PROBLEM, red=True, bold=True)


@pytest.fixture(scope="session")
def seed_password() -> str:
    value = os.environ.get("SEED_USER_PASSWORD")
    if not value:
        pytest.skip("SEED_USER_PASSWORD is not set in .env")
    return value


@pytest.fixture(scope="session")
def users(seed_password) -> dict[str, CurrentUser]:
    """One seeded CurrentUser per role, plus the second analyst and the second IR lead."""
    _add_extra_users()
    result = {role: authenticate(name, seed_password) for role, name in USERNAMES.items()}
    for key, (name, _role) in EXTRA_USERS.items():
        result[key] = authenticate(name, seed_password)
    return result


def _add_extra_users() -> None:
    """Create the two extra test accounts once, with the seeded password hash. Owner account,
    like scripts/seed.py: test setup, never the web app."""
    import psycopg

    from scripts._env import owner_conninfo
    with psycopg.connect(**owner_conninfo()) as conn:
        for name, role in EXTRA_USERS.values():
            conn.execute(
                """INSERT INTO users (username, email, password_hash, display_name, role)
                   SELECT %s, %s, password_hash, %s, %s FROM users WHERE username = 'admin'
                   ON CONFLICT (username) DO NOTHING""",
                (name, f"{name}@example.com", f"Test {name}", role))


CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def csrf_from(html: str) -> str:
    match = CSRF_RE.search(html)
    assert match, "page has no CSRF field"
    return match.group(1)


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def login(client, seed_password):
    """login(role) or login(username, password) -> CSRF token for that session.

    The client keeps the session cookie. Any earlier session is dropped first.
    """
    def _login(name: str, password: str = seed_password) -> str:
        client.cookies.clear()
        token = csrf_from(client.get("/login").text)
        r = client.post("/login", data={"csrf_token": token, "username": USERNAMES.get(name, name),
                                        "password": password}, follow_redirects=False)
        assert r.status_code == 303, f"login as {name} failed: {r.status_code}"
        return csrf_from(client.get("/dashboard").text)   # logout form carries the new token
    return _login
