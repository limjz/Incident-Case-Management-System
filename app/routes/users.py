"""Accounts: /users for the admin, /approvals for the manager.

The rules live in the account_* functions in db/roles.sql. Each one checks its caller, decides
whether a manager must approve, and writes its own audit row, so no log_action() here.
"""
import psycopg
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from app.auth import CurrentUser, hash_password, require_role, verify_csrf
from app.config import ROLES
from app.db import get_conn
from app.routes.forms import (ChangeRoleForm, CreateUserForm, DecisionForm, ReasonForm, form_model)
from app.services.workflow import WorkflowError
from app.web import render

router = APIRouter()


@router.get("/users")
def list_users(request: Request, user: CurrentUser = Depends(require_role("admin"))):
    with get_conn(user) as conn:
        # password_hash is not selectable by app_admin (column-level grant).
        users = conn.execute(
            """SELECT u.id, u.username, u.email, u.display_name, u.role, u.is_active, u.created_at,
                      coalesce(u.locked_until > now(), false) AS is_locked,
                      r.kind AS pending_kind, r.new_role AS pending_role
                 FROM users u
                 LEFT JOIN account_requests r ON r.target_user_id = u.id AND r.status = 'pending'
                ORDER BY u.id"""
        ).fetchall()
    return render(request, "users.html", user, users=users, my_id=user.id, roles=ROLES)


@router.post("/users")
def create_user(user: CurrentUser = Depends(require_role("admin")),
                _csrf: None = Depends(verify_csrf),
                form: CreateUserForm = Depends(form_model(CreateUserForm))):
    try:
        with get_conn(user) as conn:
            conn.execute("SELECT * FROM account_create(%s, %s, %s, %s, %s, %s)",
                         (form.username, form.email, form.display_name,
                          hash_password(form.password.get_secret_value()), form.role, form.reason))
    except psycopg.errors.UniqueViolation:
        raise WorkflowError("That username or email is already in use.") from None
    return RedirectResponse("/users", status_code=303)


def _change_account(user: CurrentUser, statement: str, params: tuple) -> RedirectResponse:
    try:
        with get_conn(user) as conn:
            conn.execute(statement, params)
    except psycopg.errors.UniqueViolation:
        raise WorkflowError("A request for this account is already waiting for a manager.") from None
    return RedirectResponse("/users", status_code=303)


@router.post("/users/{user_id}/role")
def change_role(user_id: int, user: CurrentUser = Depends(require_role("admin")),
                _csrf: None = Depends(verify_csrf),
                form: ChangeRoleForm = Depends(form_model(ChangeRoleForm))):
    return _change_account(user, "SELECT account_set_role(%s, %s, %s)",
                           (user_id, form.role, form.reason))


@router.post("/users/{user_id}/activate")
def activate(user_id: int, user: CurrentUser = Depends(require_role("admin")),
             _csrf: None = Depends(verify_csrf),
             form: ReasonForm = Depends(form_model(ReasonForm))):
    return _change_account(user, "SELECT account_activate(%s, %s)", (user_id, form.reason))


@router.post("/users/{user_id}/deactivate")
def deactivate(user_id: int, user: CurrentUser = Depends(require_role("admin")),
               _csrf: None = Depends(verify_csrf),
               form: ReasonForm = Depends(form_model(ReasonForm))):
    return _change_account(user, "SELECT account_deactivate(%s, %s)", (user_id, form.reason))


# ---- approvals (manager) -------------------------------------------------------

@router.get("/approvals")
def list_requests(request: Request, user: CurrentUser = Depends(require_role("manager"))):
    with get_conn(user) as conn:
        rows = conn.execute(
            """SELECT r.id, r.kind, r.new_role, r.reason, r.status, r.requested_at, r.decided_at,
                      t.username AS target_username, t.display_name AS target_name,
                      t.role AS target_role, q.display_name AS requested_by_name,
                      d.display_name AS decided_by_name,
                      r.status = 'pending' AND r.target_user_id <> %s AS can_decide
                 FROM account_requests r
                 JOIN users t ON t.id = r.target_user_id
                 JOIN users q ON q.id = r.requested_by
                 LEFT JOIN users d ON d.id = r.decided_by
                ORDER BY (r.status = 'pending') DESC, r.id DESC
                LIMIT 100""",
            (user.id,),
        ).fetchall()
    return render(request, "approvals.html", user, requests=rows)


@router.post("/approvals/{request_id}")
def decide_request(request_id: int, user: CurrentUser = Depends(require_role("manager")),
                   _csrf: None = Depends(verify_csrf),
                   form: DecisionForm = Depends(form_model(DecisionForm))):
    with get_conn(user) as conn:
        conn.execute("SELECT account_decide(%s, %s)", (request_id, form.decision == "approve"))
    return RedirectResponse("/approvals", status_code=303)
