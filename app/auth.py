"""Login, sessions, require_role() and CSRF. Junzhao only.

Teammates import: CurrentUser, require_role, verify_csrf, hash_password, verify_password.
Templates use the Jinja global csrf_input().
"""
import secrets
import threading
import time
from dataclasses import asdict, dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import HTTPException, Request
from jinja2 import pass_context
from markupsafe import Markup

from app.audit import log_action
from app.config import ROLES
from app.db import get_conn, get_login_conn

SESSION_SECONDS = 8 * 60 * 60   # also the cookie max_age in app/main.py
LOGIN_ERROR = "Invalid username or password."
LOCK_AFTER = 5                  # same numbers as auth_record_failure() in db/roles.sql
LOCK_SECONDS = 15 * 60

# Lockout, failed-login audit rows and the session check live in the database (db/roles.sql).
# Known limits, listed as future improvements in the report: no MFA, no idle timeout, and a
# copied session cookie works until it expires unless the account is deactivated or changes role.


@dataclass(frozen=True)
class CurrentUser:
    id: int
    username: str
    role: str
    display_name: str
    must_change_password: bool = False   # an admin chose the current password


class LoginRequired(Exception):
    """Raised by require_role when nobody is logged in; app/main.py turns it into a 303 to /login."""


class PasswordChangeRequired(Exception):
    """Raised by require_role until the first password is replaced; becomes a 303 to /password."""


class LoginError(Exception):
    pass


# ---- passwords -------------------------------------------------------------

_hasher = PasswordHasher()
# A real argon2 hash of a random value, so unknown usernames cost the same time as known ones.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(plain: str) -> str:
    return _hasher.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return _hasher.verify(hashed, plain)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# ---- lock message ----------------------------------------------------------
# The database does the real locking. This only decides what the login page says. It counts every
# typed username, real or made up, and never asks the database, so the message cannot reveal
# which accounts exist. It is kept in memory: after a restart the page shows LOGIN_ERROR again
# while the database lock stays in force.

_MAX_TRACKED = 10_000
_attempts: dict[int, tuple[int, float]] = {}     # hash(username): (failures, locked until)
_attempts_guard = threading.Lock()


def _failure_message(username: str) -> str:
    key = hash(username)        # not the text itself: people sometimes type a password there
    now = time.monotonic()
    with _attempts_guard:
        failures, locked_until = _attempts.pop(key, (0, 0.0))
        if locked_until <= now:
            failures += 1
            if failures >= LOCK_AFTER:
                failures, locked_until = 0, now + LOCK_SECONDS
        if len(_attempts) >= _MAX_TRACKED:
            del _attempts[next(iter(_attempts))]                # drop the oldest
        _attempts[key] = (failures, locked_until)
    if locked_until <= now:
        return LOGIN_ERROR
    minutes = int((locked_until - now + 59) // 60)
    return (f"Too many failed attempts. This username is locked. Try again in {minutes} "
            f"minute{'' if minutes == 1 else 's'}.")


def _forget_failures(username: str) -> None:
    with _attempts_guard:
        _attempts.pop(hash(username), None)


def authenticate(username: str, password: str) -> CurrentUser:
    """Return the user, or raise LoginError.

    The message never depends on whether the account exists. The database counts failures, locks
    the account for 15 minutes after five, and audits each one.
    """
    with get_login_conn() as conn:
        row = conn.execute(
            """SELECT id, username, display_name, role, password_hash, is_active, is_locked,
                      must_change_password FROM auth_lookup(%s)""",
            (username,),
        ).fetchone()
    # Always verify one hash, so unknown, locked and inactive accounts take the same time.
    password_ok = verify_password(password, row["password_hash"] if row else _DUMMY_HASH)
    ok = (row is not None and password_ok and row["is_active"] and not row["is_locked"]
          and row["role"] in ROLES)
    with get_login_conn() as conn:                # committed before the error is raised
        if ok:
            conn.execute("SELECT auth_record_success(%s)", (row["id"],))
        else:
            conn.execute("SELECT auth_record_failure(%s)", (username,))
    if not ok:
        raise LoginError(_failure_message(username))
    _forget_failures(username)
    return CurrentUser(id=row["id"], username=row["username"], role=row["role"],
                       display_name=row["display_name"],
                       must_change_password=row["must_change_password"])


# ---- sessions --------------------------------------------------------------

def login_user(request: Request, user: CurrentUser) -> None:
    request.session.clear()                       # drop anything from before login
    request.session["user"] = asdict(user) | {"login_at": int(time.time())}
    request.session["csrf"] = secrets.token_urlsafe(32)


def logout_user(request: Request) -> None:
    request.session.clear()


def current_user(request: Request) -> CurrentUser | None:
    data = request.session.get("user")
    if not data:
        return None
    if time.time() - data.get("login_at", 0) > SESSION_SECONDS:   # absolute 8-hour limit
        request.session.clear()
        return None
    try:
        return CurrentUser(id=data["id"], username=data["username"],
                           role=data["role"], display_name=data["display_name"],
                           must_change_password=data["must_change_password"])
    except KeyError:
        request.session.clear()
        return None


def session_still_valid(user: CurrentUser) -> bool:
    """False once the account is deactivated or its role changed after login."""
    with get_login_conn() as conn:
        return conn.execute("SELECT auth_session_valid(%s, %s) AS ok",
                            (user.id, user.role)).fetchone()["ok"]


def require_role(*roles: str, before_password_change: bool = False):
    """FastAPI dependency: the logged-in user, if their role is in roles.

    Not logged in, deactivated or role changed: 303 to /login. Wrong role: 403 and an audit row
    with outcome 'denied'. Still on the first password: 303 to /password, except for the routes
    that pass before_password_change=True (/password and /logout).
    """
    unknown = set(roles) - set(ROLES)
    if not roles or unknown:
        raise ValueError(f"require_role needs known roles, got {roles}")

    def dependency(request: Request) -> CurrentUser:
        user = current_user(request)
        if user is None:
            raise LoginRequired()
        if not session_still_valid(user):
            request.session.clear()
            raise LoginRequired()
        if user.must_change_password and not before_password_change:
            raise PasswordChangeRequired()
        if user.role not in roles:
            with get_conn(user) as conn:          # committed before the 403 is raised
                log_action(conn, user, "access.denied", outcome="denied",
                           detail={"method": request.method, "path": request.url.path})
            raise HTTPException(status_code=403)
        return user

    return dependency


# ---- CSRF ------------------------------------------------------------------

def csrf_token(request: Request) -> str:
    token = request.session.get("csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf"] = token
    return token


@pass_context
def csrf_input(context) -> Markup:
    """Jinja global: {{ csrf_input() }} outputs the hidden CSRF field. The token is escaped."""
    return Markup('<input type="hidden" name="csrf_token" value="{}">').format(
        csrf_token(context["request"]))


async def verify_csrf(request: Request) -> None:
    """Dependency for every POST route. Missing or wrong token: 403."""
    form = await request.form()                   # cached, the route can read it again
    sent = form.get("csrf_token")
    expected = request.session.get("csrf")
    if not expected or not isinstance(sent, str) or not secrets.compare_digest(sent, expected):
        raise HTTPException(status_code=403)
