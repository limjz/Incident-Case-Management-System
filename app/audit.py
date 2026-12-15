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


def log_action(conn: "psycopg.Connection", user: "CurrentUser | None", action: str,
               target_id: int | None = None, detail: dict | None = None,
               outcome: str = "allowed") -> None:
    """Insert one audit row in the caller's transaction.

    action is "<area>.<verb>", for example "incident.escalate"; the area becomes target_type.
    detail must never contain passwords, hashes or tokens; such keys are dropped anyway.
    """
    if outcome not in ("allowed", "denied"):
        raise ValueError("outcome must be 'allowed' or 'denied'")
    conn.execute(
        """INSERT INTO audit_log (actor_id, actor_role, action, target_type, target_id, outcome, detail)
           VALUES (%s, %s, %s, %s, %s, %s, %s)""",
        (user.id if user else None, user.role if user else None, action,
         action.split(".", 1)[0], target_id, outcome,
         Jsonb(_clean(detail)) if detail else None),
    )
