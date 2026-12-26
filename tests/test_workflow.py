"""Unit tests for app/services/workflow.py against the lifecycle table in CLAUDE.md section 3.

The expected table is written out here on purpose, not derived from workflow.ACTIONS,
so a wrong change to the rules fails these tests.
"""
import pytest

from app.services.workflow import (SEVERITIES, STATUSES, WorkflowError, allowed_actions,
                                   check_transition)

ROLES = ("l1_analyst", "ir_lead", "manager", "admin")

# action -> (roles allowed, from-statuses allowed, fields that make it valid)
LIFECYCLE = {
    "pick_up":     ({"l1_analyst"}, {"new", "triaged"}, {}),
    "return_to_pool": ({"l1_analyst"}, {"new", "triaged"}, {"reason": "end of shift"}),
    "triage":      ({"l1_analyst"}, {"new"}, {"note": "checked"}),
    "escalate":    ({"l1_analyst"}, {"new", "triaged"},
                    {"severity": "high", "category": "malware", "handoff_note": "over to IR"}),
    "take":        ({"ir_lead"}, {"escalated"}, {}),
    "return_to_ir_pool": ({"ir_lead"}, {"investigating"}, {"reason": "wrong team"}),
    "take_over":   ({"ir_lead"}, {"investigating", "resolved"}, {"reason": "on leave"}),
    "resolve":     ({"ir_lead"}, {"investigating"}, {"note": "fixed"}),
    "close":       ({"ir_lead"}, {"resolved"}, {}),
    "reopen":      ({"ir_lead"}, {"closed", "false_positive"}, {"reason": "new evidence"}),
    "soft_delete": ({"ir_lead"}, set(STATUSES), {"reason": "duplicate"}),
}
OWNER_ONLY = {"return_to_pool", "return_to_ir_pool", "triage", "escalate", "resolve", "close"}
CASES = [(a, r, s) for a in LIFECYCLE for r in ROLES for s in STATUSES]


@pytest.mark.parametrize("action,role,status", CASES)
def test_lifecycle(action, role, status):
    roles, statuses, fields = LIFECYCLE[action]
    facts = {"is_owner": action in OWNER_ONLY, "has_evidence": True}
    if role in roles and status in statuses:
        check_transition(role, action, status, "medium", fields, **facts)
    else:
        with pytest.raises(WorkflowError):
            check_transition(role, action, status, "medium", fields, **facts)


@pytest.mark.parametrize("action,status,is_owner", [
    ("resolve", "investigating", False),
    ("close", "resolved", False),
    ("return_to_ir_pool", "investigating", False),
    ("false_positive", "investigating", False),
    ("take_over", "investigating", True),
])
def test_ownership(action, status, is_owner):
    fields = {"note": "x", "reason": "x"}
    check_transition("ir_lead", action, status, "low", fields, is_owner=not is_owner)
    with pytest.raises(WorkflowError):
        check_transition("ir_lead", action, status, "low", fields, is_owner=is_owner)


@pytest.mark.parametrize("action", ["return_to_pool", "triage", "add_evidence", "escalate", "false_positive"])
def test_l1_must_pick_up_first(action):
    fields = {"note": "x", "reason": "x", "description": "x", "severity": "low", "category": "x",
              "handoff_note": "x"}
    check_transition("l1_analyst", action, "new", "low", fields, is_owner=True)
    with pytest.raises(WorkflowError):
        check_transition("l1_analyst", action, "new", "low", fields)
    with pytest.raises(WorkflowError):
        check_transition("l1_analyst", "pick_up", "new", "low", {}, is_owner=True)


@pytest.mark.parametrize("severity", SEVERITIES)
def test_high_and_critical_need_evidence(severity):
    fields = {"severity": severity, "category": "malware", "handoff_note": "over to IR"}
    check_transition("l1_analyst", "escalate", "new", "low", fields, is_owner=True, has_evidence=True)
    if severity in {"high", "critical"}:
        with pytest.raises(WorkflowError):
            check_transition("l1_analyst", "escalate", "new", "low", fields, is_owner=True)
    else:
        check_transition("l1_analyst", "escalate", "new", "low", fields, is_owner=True)


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("status", STATUSES)
def test_add_evidence(role, status):
    ok = status in {"l1_analyst": {"new", "triaged"},
                    "ir_lead": {"escalated", "investigating"}}.get(role, set())
    if ok:
        check_transition(role, "add_evidence", status, "low", {"description": "log"}, is_owner=True)
    else:
        with pytest.raises(WorkflowError):
            check_transition(role, "add_evidence", status, "low", {"description": "log"}, is_owner=True)


FP_CASES = [(r, s, sev) for r in ROLES for s in STATUSES for sev in SEVERITIES]


@pytest.mark.parametrize("role,status,severity", FP_CASES)
def test_false_positive(role, status, severity):
    if role == "ir_lead":
        ok = status in {"escalated", "investigating"}
    elif role == "l1_analyst":
        ok = status in {"new", "triaged"} and severity in {"low", "medium"}
    else:
        ok = False
    if ok:
        check_transition(role, "false_positive", status, severity, {"note": "benign"}, is_owner=True)
    else:
        with pytest.raises(WorkflowError):
            check_transition(role, "false_positive", status, severity, {"note": "benign"}, is_owner=True)


@pytest.mark.parametrize("role", ROLES)
def test_report(role):
    fields = {"title": "Phish", "description": "Mail from 192.0.2.10", "severity": "low"}
    if role == "l1_analyst":
        check_transition(role, "report", None, None, fields)
    else:
        with pytest.raises(WorkflowError):
            check_transition(role, "report", None, None, fields)


@pytest.mark.parametrize("action,role,status,missing", [
    ("triage", "l1_analyst", "new", "note"),
    ("return_to_pool", "l1_analyst", "triaged", "reason"),
    ("escalate", "l1_analyst", "new", "severity"),
    ("escalate", "l1_analyst", "new", "category"),
    ("escalate", "l1_analyst", "new", "handoff_note"),
    ("false_positive", "ir_lead", "escalated", "note"),
    ("resolve", "ir_lead", "investigating", "note"),
    ("reopen", "ir_lead", "closed", "reason"),
    ("take_over", "ir_lead", "resolved", "reason"),
    ("return_to_ir_pool", "ir_lead", "investigating", "reason"),
    ("soft_delete", "ir_lead", "new", "reason"),
])
def test_required_fields(action, role, status, missing):
    fields = dict(LIFECYCLE.get(action, (None, None, {"note": "x"}))[2])
    for blank in (None, "", "   "):
        fields[missing] = blank
        with pytest.raises(WorkflowError):
            check_transition(role, action, status, "low", fields,
                             is_owner=action in OWNER_ONLY, has_evidence=True)


def test_report_needs_title_and_description():
    for missing in ("title", "description"):
        fields = {"title": "t", "description": "d", "severity": "low", missing: " "}
        with pytest.raises(WorkflowError):
            check_transition("l1_analyst", "report", None, None, fields)


def test_unknown_action_and_severity():
    with pytest.raises(WorkflowError):
        check_transition("ir_lead", "purge", "new", "low", {})
    with pytest.raises(WorkflowError):
        check_transition("l1_analyst", "escalate", "new", "low",
                         {"severity": "extreme", "category": "x", "handoff_note": "y"}, is_owner=True)


def test_allowed_actions_examples():
    assert allowed_actions("l1_analyst", "new", "high") == ["pick_up"]
    assert allowed_actions("l1_analyst", "new", "low", is_owner=True) == [
        "return_to_pool", "triage", "add_evidence", "escalate", "false_positive"]
    assert allowed_actions("l1_analyst", "new", "high", is_owner=True) == [
        "return_to_pool", "triage", "add_evidence", "escalate"]
    assert allowed_actions("l1_analyst", "escalated", "low") == []
    assert allowed_actions("ir_lead", "resolved", "low", is_owner=True) == ["close", "soft_delete"]
    assert allowed_actions("ir_lead", "resolved", "low") == ["take_over", "soft_delete"]
    assert allowed_actions("manager", "new", "low") == []
    assert allowed_actions("ir_lead", "closed", "high") == ["reopen", "soft_delete"]


def test_returns_reset_the_status():
    """A return puts the case back where it entered its pool (CLAUDE.md section 3)."""
    assert check_transition("l1_analyst", "return_to_pool", "triaged", "low",
                            {"reason": "x"}, is_owner=True).to_status == "new"
    assert check_transition("ir_lead", "return_to_ir_pool", "investigating", "low",
                            {"reason": "x"}, is_owner=True).to_status == "escalated"
