"""GET/POST /users (admin)."""
from fastapi import APIRouter, Depends, HTTPException, Request

from app.auth import CurrentUser, require_role, verify_csrf
from app.db import get_conn
from app.web import render

router = APIRouter()


@router.get("/users")
def list_users(request: Request, user: CurrentUser = Depends(require_role("admin"))):
    with get_conn(user) as conn:
        # password_hash is not selectable by app_admin (column-level grant).
        users = conn.execute(
            """SELECT id, username, email, display_name, role, is_active, created_at
                 FROM users ORDER BY id"""
        ).fetchall()
    return render(request, "users.html", user, users=users)


@router.post("/users")
def create_user(user: CurrentUser = Depends(require_role("admin")),
                _csrf: None = Depends(verify_csrf)):
    # TODO(backend teammate): a UserForm model, auth.hash_password, INSERT through get_conn,
    # log_action "user.create". Password rules are a SECURITY-TODO in app/auth.py.
    raise HTTPException(status_code=501)
