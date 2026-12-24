"""GET/POST /login, POST /logout, GET/POST /password, GET /."""
from dataclasses import replace

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from app.audit import log_action
from app.auth import (CurrentUser, LoginError, authenticate, current_user, hash_password,
                      login_user, logout_user, require_role, verify_csrf)
from app.config import ROLES
from app.db import get_conn
from app.routes.forms import LoginForm, PasswordForm, form_model
from app.web import render

router = APIRouter()


@router.get("/login")
def login_page(request: Request):
    if current_user(request):
        return RedirectResponse("/dashboard", status_code=303)
    return render(request, "login.html", error=None)


@router.post("/login")
def login_submit(request: Request, _csrf: None = Depends(verify_csrf),
                 form: LoginForm = Depends(form_model(LoginForm))):
    try:
        user = authenticate(form.username, form.password)
    except LoginError as e:
        return render(request, "login.html", error=str(e), status_code=401)
    login_user(request, user)
    with get_conn(user) as conn:
        log_action(conn, user, "auth.login", user.id)
    return RedirectResponse("/dashboard", status_code=303)


@router.post("/logout")
def logout(request: Request,
           user: CurrentUser = Depends(require_role(*ROLES, before_password_change=True)),
           _csrf: None = Depends(verify_csrf)):
    with get_conn(user) as conn:
        log_action(conn, user, "auth.logout", user.id)
    logout_user(request)
    return RedirectResponse("/login", status_code=303)


@router.get("/password")
def password_page(request: Request,
                  user: CurrentUser = Depends(require_role(*ROLES, before_password_change=True))):
    return render(request, "password.html", user, error=None, first_login=user.must_change_password)


@router.post("/password")
def change_password(request: Request,
                    user: CurrentUser = Depends(require_role(*ROLES, before_password_change=True)),
                    _csrf: None = Depends(verify_csrf),
                    form: PasswordForm = Depends(form_model(PasswordForm))):
    def refuse(message: str):
        return render(request, "password.html", user, status_code=400, error=message,
                      first_login=user.must_change_password)

    new = form.new_password.get_secret_value()
    if new != form.confirm_password.get_secret_value():
        return refuse("The two new passwords do not match.")
    if new == form.current_password.get_secret_value():
        return refuse("The new password must be different from the current one.")
    try:            # wrong guesses count towards the same lockout as the login page
        authenticate(user.username, form.current_password.get_secret_value())
    except LoginError:
        return refuse("The current password is not correct.")
    with get_conn(user) as conn:      # the database writes this audit row itself
        conn.execute("SELECT account_change_own_password(%s)", (hash_password(new),))
    login_user(request, replace(user, must_change_password=False))
    return RedirectResponse("/dashboard", status_code=303)


@router.get("/")
def home(user: CurrentUser = Depends(require_role(*ROLES))):
    return RedirectResponse("/dashboard", status_code=303)
