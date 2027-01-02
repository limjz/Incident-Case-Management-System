"""FastAPI app object `app` and GET /health."""
import logging
from contextlib import asynccontextmanager
from pathlib import Path

import psycopg
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from app.audit import log_action
from app.auth import SESSION_SECONDS, LoginRequired, PasswordChangeRequired, current_user
from app.config import get_settings
from app.db import close_pools, get_conn
from app.routes import audit, auth, dashboard, incidents, users
from app.services.workflow import WorkflowError
from app.web import render

settings = get_settings()  # refuses to start if a secret is missing
log = logging.getLogger("incident")


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield
    close_pools()


docs_off = settings.is_production
app = FastAPI(
    title="Incident Case Management",
    lifespan=lifespan,
    docs_url=None if docs_off else "/docs",
    redoc_url=None if docs_off else "/redoc",
    openapi_url=None if docs_off else "/openapi.json",
)

app.add_middleware(
    SessionMiddleware,
    secret_key=settings.SECRET_KEY.get_secret_value(),
    session_cookie="session",      # HttpOnly is always set by Starlette
    max_age=SESSION_SECONDS,       # 8 hours
    same_site="lax",
    https_only=settings.is_production,
)
# Security headers (CSP, X-Frame-Options, HSTS) are set by Nginx: deploy/nginx/00-hardening.conf

app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
for module in (auth, dashboard, incidents, audit, users):
    app.include_router(module.router)


@app.get("/health")
def health():
    return {"status": "ok"}


# ---- errors: generic messages only, details go to the log --------------------

MESSAGES = {
    400: "The form was not valid. Check your input and try again.",
    401: "Please log in.",
    403: "You do not have permission to do that.",
    404: "Not found.",
    405: "Not allowed.",
    409: "That change is not allowed.",
    413: "That file is too large. The limit is 5 MB.",
    501: "Not implemented yet.",
}


def error_page(request: Request, status: int, message: str | None = None):
    try:
        user = current_user(request)
    except AssertionError:   # 500 handler runs outside the session middleware
        user = None
    return render(request, "error.html", user, status_code=status,
                  status=status, message=message or MESSAGES.get(status, "Something went wrong."))


@app.exception_handler(LoginRequired)
async def login_required(request: Request, exc: LoginRequired):
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(PasswordChangeRequired)
async def password_change_required(request: Request, exc: PasswordChangeRequired):
    return RedirectResponse("/password", status_code=303)


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    return error_page(request, exc.status_code)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    return error_page(request, 400)


@app.exception_handler(WorkflowError)
async def workflow_error(request: Request, exc: WorkflowError):
    audit_denied(request, "workflow.denied", str(exc))
    return error_page(request, 409, str(exc))


def audit_denied(request: Request, action: str, reason: str) -> None:
    """The action's transaction was rolled back; record the denied attempt in a new one."""
    user = current_user(request)
    if user is None:
        return
    try:
        with get_conn(user) as conn:
            log_action(conn, user, action, outcome="denied",
                       detail={"path": request.url.path, "reason": reason})
    except psycopg.Error as e:      # for example, deactivated in the middle of this request
        log.warning("could not audit %s on %s: %s", action, request.url.path, type(e).__name__)


def db_refusal(status: int):
    """Handler for a rule the database enforced: audit it, log it, show a generic message."""
    async def handler(request: Request, exc: psycopg.Error):
        reason = exc.diag.message_primary or type(exc).__name__
        log.warning("database refused %s %s: %s", request.method, request.url.path, reason)
        audit_denied(request, "database.denied", reason)
        return error_page(request, status)
    return handler


app.add_exception_handler(psycopg.errors.InsufficientPrivilege, db_refusal(403))
app.add_exception_handler(psycopg.errors.NoDataFound, db_refusal(404))
app.add_exception_handler(psycopg.errors.CheckViolation, db_refusal(409))


@app.exception_handler(Exception)
async def server_error(request: Request, exc: Exception):
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return error_page(request, 500)
