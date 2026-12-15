"""Incident lifecycle: the single source of truth for status changes (CLAUDE.md section 3).

No SQL that changes an incident's status exists anywhere else. The database repeats
the from-to rules in a trigger (db/schema.sql), so a bug here is still caught there.
"""
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import psycopg

    from app.auth import CurrentUser

STATUSES = ("new", "triaged", "escalated", "investigating", "resolved", "closed", "false_positive")
SEVERITIES = ("low", "medium", "high", "critical")


class WorkflowError(Exception):
    """A transition the rules do not allow. The message is safe to show to the user."""


@dataclass(frozen=True)
class Rule:
    roles: frozenset[str]
    from_statuses: frozenset[str]   # empty for "report" (creates the incident)
    to_status: str | None           # None: status does not change (soft_delete)
    required: tuple[str, ...]


def _rule(roles, from_statuses, to_status, required=()):
    return Rule(frozenset(roles), frozenset(from_statuses), to_status, tuple(required))


ACTIONS: dict[str, Rule] = {
    "report":         _rule({"l1_analyst", "ir_lead"}, (), "new", ("title", "description", "severity")),
    "triage":         _rule({"l1_analyst", "ir_lead"}, {"new"}, "triaged", ("note",)),
    "escalate":       _rule({"l1_analyst"}, {"new", "triaged"}, "escalated",
                            ("severity", "category", "handoff_note")),
    "false_positive": _rule({"l1_analyst", "ir_lead"}, {"new", "triaged", "escalated"},
                            "false_positive", ("note",)),
    "take":           _rule({"ir_lead"}, {"escalated"}, "investigating"),
    "resolve":        _rule({"ir_lead"}, {"investigating"}, "resolved", ("note",)),
    "close":          _rule({"ir_lead"}, {"resolved"}, "closed"),
    "reopen":         _rule({"ir_lead"}, {"closed", "false_positive"}, "investigating", ("reason",)),
    "soft_delete":    _rule({"ir_lead"}, STATUSES, None),
}

# L1 may flag a false positive only for Low/Medium cases that are still new or triaged.
L1_FALSE_POSITIVE_SEVERITIES = frozenset({"low", "medium"})
L1_FALSE_POSITIVE_STATUSES = frozenset({"new", "triaged"})


def _check_rules(role: str, action: str, status: str | None, severity: str | None) -> Rule:
    rule = ACTIONS.get(action)
    if rule is None:
        raise WorkflowError(f"Unknown action: {action}")
    if role not in rule.roles:
        raise WorkflowError(f"Your role may not {action.replace('_', ' ')} incidents.")
    if action != "report" and status not in rule.from_statuses:
        raise WorkflowError(f"Cannot {action.replace('_', ' ')} an incident that is {status}.")
    if action == "false_positive" and role == "l1_analyst":
        if status not in L1_FALSE_POSITIVE_STATUSES or severity not in L1_FALSE_POSITIVE_SEVERITIES:
            raise WorkflowError("Analysts may flag only Low or Medium incidents that are new or "
                                "triaged as false positives. Escalate it instead.")
    return rule


def check_transition(role: str, action: str, status: str | None, severity: str | None,
                     fields: dict) -> Rule:
    """Pure check of one action. Returns the rule, or raises WorkflowError."""
    rule = _check_rules(role, action, status, severity)
    for name in rule.required:
        value = fields.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            raise WorkflowError(f"{name.replace('_', ' ').capitalize()} is required.")
    if "severity" in rule.required and fields["severity"] not in SEVERITIES:
        raise WorkflowError("Unknown severity.")
    return rule


def allowed_actions(role: str, status: str, severity: str) -> list[str]:
    """Actions this role can take on an incident right now (for showing buttons only)."""
    allowed = []
    for action in ACTIONS:
        if action == "report":
            continue
        try:
            _check_rules(role, action, status, severity)
        except WorkflowError:
            continue
        allowed.append(action)
    return allowed


def apply_action(conn: "psycopg.Connection", user: "CurrentUser", incident_id: int | None,
                 action: str, **fields) -> int:
    """Check the rules and apply one action in the caller's transaction. Returns the incident id.

    The caller writes the audit row (log_action) in the same get_conn() block.
    """
    if action == "report":
        check_transition(user.role, action, None, None, fields)
        row = conn.execute(
            """INSERT INTO incidents (title, description, severity, category, status, reporter_id)
               VALUES (%s, %s, %s, %s, 'new', %s) RETURNING id""",
            (fields["title"], fields["description"], fields["severity"],
             fields.get("category") or None, user.id),
        ).fetchone()
        return row["id"]

    # FOR UPDATE locks the row and, through row-level security, only returns rows
    # this account may update.
    row = conn.execute(
        "SELECT status, severity, deleted_at FROM incidents WHERE id = %s FOR UPDATE",
        (incident_id,),
    ).fetchone()
    if row is None or row["deleted_at"] is not None:
        raise WorkflowError("Incident not found, or you cannot change it.")
    rule = check_transition(user.role, action, row["status"], row["severity"], fields)

    if action == "escalate":
        conn.execute(
            """UPDATE incidents SET status = %s, severity = %s, category = %s, handoff_note = %s
               WHERE id = %s""",
            (rule.to_status, fields["severity"], fields["category"], fields["handoff_note"],
             incident_id),
        )
    elif action == "take":
        # SECURITY-TODO(junzhao): "assign" to another IR lead needs a way to check the
        # assignee is an active ir_lead (ir_lead cannot read users.role). Take = self for now.
        conn.execute("UPDATE incidents SET status = %s, owner_id = %s WHERE id = %s",
                     (rule.to_status, user.id, incident_id))
    elif action == "soft_delete":
        conn.execute("UPDATE incidents SET deleted_at = now() WHERE id = %s", (incident_id,))
    else:
        conn.execute("UPDATE incidents SET status = %s WHERE id = %s", (rule.to_status, incident_id))

    note = fields.get("note")
    if action == "reopen":
        note = f"Reopened: {fields['reason']}"
    if note:
        conn.execute(
            "INSERT INTO incident_notes (incident_id, author_id, body) VALUES (%s, %s, %s)",
            (incident_id, user.id, note),
        )
    return incident_id
