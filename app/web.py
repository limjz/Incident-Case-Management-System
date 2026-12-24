"""Shared Jinja2 templates and the render() helper. Autoescape is always on."""
from pathlib import Path

import jinja2
from fastapi import Request
from fastapi.templating import Jinja2Templates

from app.auth import CurrentUser, csrf_input

TEMPLATE_DIR = Path(__file__).parent / "templates"

_env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(TEMPLATE_DIR),
    autoescape=True,  # never turn this off
)
_env.globals["csrf_input"] = csrf_input
templates = Jinja2Templates(env=_env)

# Menu entries per role. Hiding a link is not security: every route checks the role itself.
NAV = [
    ("Dashboard", "/dashboard", {"l1_analyst", "ir_lead", "manager", "admin"}),
    ("Incidents", "/incidents", {"l1_analyst", "ir_lead", "manager"}),
    ("Report incident", "/incidents/new", {"l1_analyst"}),
    ("Approvals", "/approvals", {"manager"}),
    ("Audit log", "/audit", {"manager"}),
    ("Users", "/users", {"admin"}),
    ("Change password", "/password", {"l1_analyst", "ir_lead", "manager", "admin"}),
]


def render(request: Request, name: str, user: CurrentUser | None = None,
           status_code: int = 200, **context):
    """Render a template. Every page gets user = {name, role} (or None) and nav."""
    page_user = {"name": user.display_name, "role": user.role} if user else None
    nav = [{"label": label, "url": url} for label, url, roles in NAV
           if user and user.role in roles]
    return templates.TemplateResponse(
        request, name, {"user": page_user, "nav": nav, **context}, status_code=status_code)
