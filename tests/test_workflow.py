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
    "triage":      ({"l1_analyst", "ir_lead"}, {"new"}, {"note": "checked"}),
    "escalate":    ({"l1_analyst"}, {"new", "triaged"},
                    {"severity": "high", "category": "malware", "handoff_note": "over to IR"}),
    "take":        ({"ir_lead"}, {"escalated"}, {}),
    "resolve":     ({"ir_lead"}, {"investigating"}, {"note": "fixed"}),
    "close":       ({"ir_lead"}, {"resolved"}, {}),
    "reopen":      ({"ir_lead"}, {"closed", "false_positive"}, {"reason": "new evidence"}),
    "soft_delete": ({"ir_lead"}, set(STATUSES), {}),
}
CASES = [(a, r, s) for a in LIFECYCLE for r in ROLES for s in STATUSES]


@pytest.mark.parametrize("action,role,status", CASES)
def test_lifecycle(action, role, status):
    roles, statuses, fields = LIFECYCLE[action]
    if role in roles and status in statuses:
        check_transition(role, action, status, "medium", fields)
    else:
        with pytest.raises(WorkflowError):
            check_transition(role, action, status, "medium", fields)


FP_CASES = [(r, s, sev) for r in ROLES for s in STATUSES for sev in SEVERITIES]


@pytest.mark.parametrize("role,status,severity", FP_CASES)
def test_false_positive(role, status, severity):
    if role == "ir_lead":
        ok = status in {"new", "triaged", "escalated"}
    elif role == "l1_analyst":
        ok = status in {"new", "triaged"} and severity in {"low", "medium"}
    else:
        ok = False
    if ok:
        check_transition(role, "false_positive", status, severity, {"note": "benign"})
    else:
        with pytest.raises(WorkflowError):
            check_transition(role, "false_positive", status, severity, {"note": "benign"})


@pytest.mark.parametrize("role", ROLES)
def test_report(role):
    fields = {"title": "Phish", "description": "Mail from 192.0.2.10", "severity": "low"}
    if role in {"l1_analyst", "ir_lead"}:
        check_transition(role, "report", None, None, fields)
    else:
        with pytest.raises(WorkflowError):
            check_transition(role, "report", None, None, fields)


@pytest.mark.parametrize("action,role,status,missing", [
    ("triage", "l1_analyst", "new", "note"),
    ("escalate", "l1_analyst", "new", "severity"),
    ("escalate", "l1_analyst", "new", "category"),
    ("escalate", "l1_analyst", "new", "handoff_note"),
    ("false_positive", "ir_lead", "escalated", "note"),
    ("resolve", "ir_lead", "investigating", "note"),
    ("reopen", "ir_lead", "closed", "reason"),
])
def test_required_fields(action, role, status, missing):
    fields = dict(LIFECYCLE.get(action, (None, None, {"note": "x"}))[2])
    for blank in (None, "", "   "):
        fields[missing] = blank
        with pytest.raises(WorkflowError):
            check_transition(role, action, status, "low", fields)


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
                         {"severity": "extreme", "category": "x", "handoff_note": "y"})


def test_allowed_actions_examples():
    assert allowed_actions("l1_analyst", "new", "low") == ["triage", "escalate", "false_positive"]
    assert allowed_actions("l1_analyst", "escalated", "low") == []
    assert allowed_actions("manager", "new", "low") == []
    assert allowed_actions("ir_lead", "closed", "high") == ["reopen", "soft_delete"]
