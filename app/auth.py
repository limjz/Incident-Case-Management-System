"""Login, sessions, require_role() and CSRF. Junzhao only.

Teammates import: CurrentUser, require_role, verify_csrf, hash_password, verify_password.
Templates use the Jinja global csrf_input().
"""
import secrets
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

# SECURITY-TODO(junzhao): login rate limiting and account lockout after repeated failures.
# SECURITY-TODO(junzhao): password rules (length, breached-password check) when admin creates users.
# SECURITY-TODO(junzhao): session hardening: server-side session store or revocation list,
#   idle timeout, binding to user agent; signed cookies cannot be revoked before they expire.
# SECURITY-TODO(junzhao): audit failed logins. app_login may only run auth_lookup, so this
#   needs a second SECURITY DEFINER function (for example auth_log_failure).


@dataclass(frozen=True)
class CurrentUser:
    id: int
    username: str
    role: str
    display_name: str


class LoginRequired(Exception):
    """Raised by require_role when nobody is logged in; app/main.py turns it into a 303 to /login."""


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


def authenticate(username: str, password: str) -> CurrentUser:
    """Return the user, or raise LoginError with the same message for every failure."""
    with get_login_conn() as conn:
        row = conn.execute(
            "SELECT id, username, display_name, role, password_hash, is_active FROM auth_lookup(%s)",
            (username,),
        ).fetchone()
    if row is None:
        verify_password(password, _DUMMY_HASH)   # same work, same message
        raise LoginError(LOGIN_ERROR)
    if not verify_password(password, row["password_hash"]) or not row["is_active"]:
        raise LoginError(LOGIN_ERROR)
    if row["role"] not in ROLES:
        raise LoginError(LOGIN_ERROR)
    return CurrentUser(id=row["id"], username=row["username"],
                       role=row["role"], display_name=row["display_name"])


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
                           role=data["role"], display_name=data["display_name"])
    except KeyError:
        request.session.clear()
        return None


def require_role(*roles: str):
    """FastAPI dependency: the logged-in user, if their role is in roles.

    Not logged in: 303 to /login. Wrong role: 403 and an audit row with outcome 'denied'.
    """
    unknown = set(roles) - set(ROLES)
    if not roles or unknown:
        raise ValueError(f"require_role needs known roles, got {roles}")

    def dependency(request: Request) -> CurrentUser:
        user = current_user(request)
        if user is None:
            raise LoginRequired()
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
