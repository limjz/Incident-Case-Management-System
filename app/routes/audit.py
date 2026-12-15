"""GET /audit (manager)."""
from fastapi import APIRouter, Depends, Request

from app.auth import CurrentUser, require_role
from app.db import get_conn
from app.web import render

router = APIRouter()


@router.get("/audit")
def audit_log(request: Request, user: CurrentUser = Depends(require_role("manager"))):
    with get_conn(user) as conn:
        rows = conn.execute(
            """SELECT a.at, a.actor_role, u.display_name AS actor_name, a.action,
                      a.target_type, a.target_id, a.outcome, a.detail::text AS detail
                 FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
                ORDER BY a.id DESC
                LIMIT 200"""   # ponytail: fixed limit, add filters/paging when needed
        ).fetchall()
    return render(request, "audit.html", user, rows=rows)
