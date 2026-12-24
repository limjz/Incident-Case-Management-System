"""Append-only audit log. Call log_action() inside the same get_conn() block as the change."""
from typing import TYPE_CHECKING, Any

from psycopg.types.json import Jsonb

if TYPE_CHECKING:
    import psycopg

    from app.auth import CurrentUser

# Keys never stored in detail, matched as substrings (case-insensitive).
_SECRET_WORDS = ("password", "hash", "token", "secret", "csrf", "session", "key")


def _clean(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _clean(v) for k, v in value.items()
                if not any(w in str(k).lower() for w in _SECRET_WORDS)}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    return value


def log_action(conn: "psycopg.Connection", user: "CurrentUser", action: str,
               target_id: int | None = None, detail: dict | None = None,
               outcome: str = "allowed") -> None:
    """Write one audit row in the caller's transaction, through the database's log_event().

    The database fills in who (app.user_id, set by get_conn(user)), their role and the time,
    so a bug here cannot blame someone else. Do not log a soft delete: incident_delete() does.

    action is "<area>.<verb>", for example "incident.escalate"; the area becomes target_type.
    detail must never contain passwords, hashes or tokens; such keys are dropped anyway.
    """
    if outcome not in ("allowed", "denied"):
        raise ValueError("outcome must be 'allowed' or 'denied'")
    conn.execute("SELECT log_event(%s, %s, %s, %s, %s)",
                 (action, action.split(".", 1)[0], target_id, outcome,
                  Jsonb(_clean(detail)) if detail else None))
