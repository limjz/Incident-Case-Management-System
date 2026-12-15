"""GET/POST /login, POST /logout, GET /."""
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse

from app.audit import log_action
from app.auth import (CurrentUser, LoginError, authenticate, current_user, login_user,
                      logout_user, require_role, verify_csrf)
from app.config import ROLES
from app.db import get_conn
from app.routes.forms import LoginForm, form_model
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
def logout(request: Request, user: CurrentUser = Depends(require_role(*ROLES)),
           _csrf: None = Depends(verify_csrf)):
    with get_conn(user) as conn:
        log_action(conn, user, "auth.logout", user.id)
    logout_user(request)
    return RedirectResponse("/login", status_code=303)


@router.get("/")
def home(user: CurrentUser = Depends(require_role(*ROLES))):
    return RedirectResponse("/dashboard", status_code=303)
