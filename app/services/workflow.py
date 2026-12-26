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
    to_status: str | None           # None: status does not change
    required: tuple[str, ...]
    owner_only: bool


def _rule(roles, from_statuses, to_status, required=(), owner_only=False):
    return Rule(frozenset(roles), frozenset(from_statuses), to_status, tuple(required), owner_only)


ACTIONS: dict[str, Rule] = {
    "report":         _rule({"l1_analyst"}, (), "new", ("title", "description", "severity")),
    "pick_up":        _rule({"l1_analyst"}, {"new", "triaged"}, None),
    "return_to_pool": _rule({"l1_analyst"}, {"new", "triaged"}, "new", ("reason",)),
    "triage":         _rule({"l1_analyst"}, {"new"}, "triaged", ("note",)),
    "add_evidence":   _rule({"l1_analyst", "ir_lead"}, {"new", "triaged", "escalated", "investigating"},
                            None, ("description",)),
    "escalate":       _rule({"l1_analyst"}, {"new", "triaged"}, "escalated",
                            ("severity", "category", "handoff_note")),
    "take":           _rule({"ir_lead"}, {"escalated"}, "investigating"),
    "return_to_ir_pool": _rule({"ir_lead"}, {"investigating"}, "escalated", ("reason",), owner_only=True),
    "take_over":      _rule({"ir_lead"}, {"investigating", "resolved"}, None, ("reason",)),
    "resolve":        _rule({"ir_lead"}, {"investigating"}, "resolved", ("note",), owner_only=True),
    "close":          _rule({"ir_lead"}, {"resolved"}, "closed", owner_only=True),
    "false_positive": _rule({"l1_analyst", "ir_lead"}, {"new", "triaged", "escalated", "investigating"},
                            "false_positive", ("note",)),
    "reopen":         _rule({"ir_lead"}, {"closed", "false_positive"}, "investigating", ("reason",)),
    "soft_delete":    _rule({"ir_lead"}, STATUSES, None, ("reason",)),
}

# L1 works on a case before escalation, the IR lead after it. This splits the two actions
# that both roles have (add_evidence and false_positive).
L1_STATUSES = frozenset({"new", "triaged"})
IR_STATUSES = frozenset({"escalated", "investigating"})
# L1 may flag a false positive only for Low/Medium cases. The rest need an IR lead's check.
L1_FALSE_POSITIVE_SEVERITIES = frozenset({"low", "medium"})
EVIDENCE_SEVERITIES = frozenset({"high", "critical"})   # need evidence before escalation


# "Owner" is the analyst in picked_up_by for L1 and the IR lead in assigned_to for IR.
# L1 never sees a case another analyst picked up (row-level security), so for L1
# "not the owner" always means the case is in the L1 pool.

def _check_rules(role: str, action: str, status: str | None, severity: str | None,
                 is_owner: bool) -> Rule:
    rule = ACTIONS.get(action)
    if rule is None:
        raise WorkflowError(f"Unknown action: {action}")
    if role not in rule.roles:
        raise WorkflowError(f"Your role may not {action.replace('_', ' ')} incidents.")
    if action != "report" and status not in rule.from_statuses:
        raise WorkflowError(f"Cannot {action.replace('_', ' ')} an incident that is {status}.")
    if action in ("add_evidence", "false_positive"):
        if status not in (L1_STATUSES if role == "l1_analyst" else IR_STATUSES):
            raise WorkflowError(f"Your role may not {action.replace('_', ' ')} on an incident "
                                f"that is {status}.")
    if role == "l1_analyst" and action not in ("report", "pick_up") and not is_owner:
        raise WorkflowError("Pick up this case first.")
    if action == "pick_up" and is_owner:
        raise WorkflowError("You already picked up this case.")
    if action == "false_positive":
        if role == "l1_analyst" and severity not in L1_FALSE_POSITIVE_SEVERITIES:
            raise WorkflowError("Analysts may flag only Low or Medium incidents as false positives. "
                                "Add evidence and escalate it instead.")
        if role == "ir_lead" and status == "investigating" and not is_owner:
            raise WorkflowError("Only the case owner may do that. Take over the case first.")
    if rule.owner_only and not is_owner:
        raise WorkflowError("Only the case owner may do that. Take over the case first.")
    if action == "take_over" and is_owner:
        raise WorkflowError("You already own this case.")
    return rule


def check_transition(role: str, action: str, status: str | None, severity: str | None,
                     fields: dict, *, is_owner: bool = False, has_evidence: bool = False) -> Rule:
    """Pure check of one action. Returns the rule, or raises WorkflowError."""
    rule = _check_rules(role, action, status, severity, is_owner)
    for name in rule.required:
        value = fields.get(name)
        if value is None or (isinstance(value, str) and not value.strip()):
            raise WorkflowError(f"{name.replace('_', ' ').capitalize()} is required.")
    if "severity" in rule.required and fields["severity"] not in SEVERITIES:
        raise WorkflowError("Unknown severity.")
    if action == "escalate" and fields["severity"] in EVIDENCE_SEVERITIES and not has_evidence:
        raise WorkflowError("Add evidence before you escalate a High or Critical incident.")
    return rule


def allowed_actions(role: str, status: str, severity: str, is_owner: bool = False) -> list[str]:
    """Actions this role can take on an incident right now (for showing buttons only)."""
    allowed = []
    for action in ACTIONS:
        if action == "report":
            continue
        try:
            _check_rules(role, action, status, severity, is_owner)
        except WorkflowError:
            continue
        allowed.append(action)
    return allowed


# Actions whose reason is saved as a note, so the next person on the case can read it.
# A return to a pool is not one of them: its reason goes to the audit log only, and the
# next person sees a fresh case (db/rls.sql hides the earlier notes and evidence).
NOTE_PREFIX = {"reopen": "Reopened", "take_over": "Took over the case"}


def is_case_owner(user: "CurrentUser", incident: dict) -> bool:
    column = "picked_up_by" if user.role == "l1_analyst" else "assigned_to"
    return incident[column] == user.id


def apply_action(conn: "psycopg.Connection", user: "CurrentUser", incident_id: int | None,
                 action: str, **fields) -> int:
    """Check the rules and apply one action in the caller's transaction. Returns the incident id.

    The caller writes the audit row (log_action) in the same get_conn() block, except for
    soft_delete, where the database writes it. The database also sets every time and resolved_by.
    """
    if action == "report":
        check_transition(user.role, action, None, None, fields)
        row = conn.execute(
            """INSERT INTO incidents (title, description, severity, category,
                                      personal_data_involved, reported_by)
               VALUES (%s, %s, %s, %s, %s, %s) RETURNING id""",
            (fields["title"], fields["description"], fields["severity"],
             fields.get("category") or None, fields.get("personal_data_involved", False), user.id),
        ).fetchone()
        return row["id"]

    # FOR UPDATE locks the row and, through row-level security, only returns rows
    # this account may update.
    row = conn.execute(
        """SELECT status, severity, picked_up_by, assigned_to,
                  EXISTS (SELECT 1 FROM evidence e WHERE e.incident_id = incidents.id) AS has_evidence
             FROM incidents WHERE id = %s FOR UPDATE""",
        (incident_id,),
    ).fetchone()
    if row is None:
        raise WorkflowError("Incident not found, or you cannot change it.")
    rule = check_transition(user.role, action, row["status"], row["severity"], fields,
                            is_owner=is_case_owner(user, row), has_evidence=row["has_evidence"])

    # The note goes in first: L1 may not write to a case they have just handed on or ended.
    note = fields.get("note")
    if action in NOTE_PREFIX:
        note = f"{NOTE_PREFIX[action]}: {fields['reason']}"
    if note:
        conn.execute(
            "INSERT INTO incident_notes (incident_id, author_id, body) VALUES (%s, %s, %s)",
            (incident_id, user.id, note),
        )

    if action == "add_evidence":
        conn.execute(
            """INSERT INTO evidence (incident_id, filename, description, content, added_by)
               VALUES (%s, %s, %s, %s, %s)""",
            (incident_id, fields["filename"], fields["description"], fields["content"], user.id),
        )
    elif action == "escalate":
        conn.execute(
            """UPDATE incidents SET status = %s, severity = %s, category = %s, handoff_note = %s,
                                    personal_data_involved = %s
               WHERE id = %s""",
            (rule.to_status, fields["severity"], fields["category"], fields["handoff_note"],
             fields.get("personal_data_involved", False), incident_id),
        )
    elif action in ("take", "reopen"):
        conn.execute("UPDATE incidents SET status = %s, assigned_to = %s WHERE id = %s",
                     (rule.to_status, user.id, incident_id))
    elif action == "pick_up":
        conn.execute("UPDATE incidents SET picked_up_by = %s WHERE id = %s", (user.id, incident_id))
    elif action == "return_to_pool":      # back to new, as when it was reported
        conn.execute("UPDATE incidents SET status = %s, picked_up_by = NULL WHERE id = %s",
                     (rule.to_status, incident_id))
    elif action == "return_to_ir_pool":   # back to escalated with no owner
        conn.execute("UPDATE incidents SET status = %s, assigned_to = NULL WHERE id = %s",
                     (rule.to_status, incident_id))
    elif action == "take_over":
        conn.execute("UPDATE incidents SET assigned_to = %s WHERE id = %s", (user.id, incident_id))
    elif action in ("resolve", "false_positive"):
        conn.execute("UPDATE incidents SET status = %s, resolution_summary = %s WHERE id = %s",
                     (rule.to_status, fields["note"], incident_id))
    elif action == "soft_delete":
        conn.execute("SELECT incident_delete(%s, %s)", (incident_id, fields["reason"]))
    else:   # triage, close
        conn.execute("UPDATE incidents SET status = %s WHERE id = %s", (rule.to_status, incident_id))
    return incident_id
