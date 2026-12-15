"""GET /dashboard."""
from fastapi import APIRouter, Depends, Request

from app.auth import CurrentUser, require_role
from app.config import ROLES
from app.db import get_conn
from app.web import render

router = APIRouter()


@router.get("/dashboard")
def dashboard(request: Request, user: CurrentUser = Depends(require_role(*ROLES))):
    with get_conn(user) as conn:
        if user.role == "admin":
            # Admin never sees incident content, only the counts view.
            stats = conn.execute(
                "SELECT metric, label, total FROM system_stats ORDER BY metric, label").fetchall()
            return render(request, "dashboard.html", user, counts=None, stats=stats)
        # Row-level security limits what each role counts (L1: own cases only).
        counts = conn.execute(
            "SELECT status, count(*) AS total FROM incidents GROUP BY status ORDER BY status"
        ).fetchall()
    return render(request, "dashboard.html", user, counts=counts, stats=None)
