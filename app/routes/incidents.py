"""Incident pages and one small route per workflow action."""
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse

from app.audit import log_action
from app.auth import CurrentUser, require_role, verify_csrf
from app.db import get_conn
from app.routes.forms import (EmptyForm, EscalateForm, NoteForm, ReopenForm, ReportForm,
                              TriageForm, form_model)
from app.services import workflow
from app.web import render

router = APIRouter(prefix="/incidents")

VIEWERS = ("l1_analyst", "ir_lead", "manager")
REPORTERS = ("l1_analyst", "ir_lead")


def _back(incident_id: int) -> RedirectResponse:
    return RedirectResponse(f"/incidents/{incident_id}", status_code=303)


# ---- pages -----------------------------------------------------------------

@router.get("")
def list_incidents(request: Request, user: CurrentUser = Depends(require_role(*VIEWERS))):
    with get_conn(user) as conn:
        incidents = conn.execute(
            """SELECT i.id, i.title, i.status, i.severity, i.created_at,
                      o.display_name AS owner_name, i.deleted_at IS NOT NULL AS is_deleted
                 FROM incidents i
                 LEFT JOIN users o ON o.id = i.owner_id
                ORDER BY i.updated_at DESC
                LIMIT 200"""   # ponytail: fixed limit, add paging when lists outgrow it
        ).fetchall()
    return render(request, "incidents_list.html", user, incidents=incidents)


@router.get("/new")
def new_incident_page(request: Request, user: CurrentUser = Depends(require_role(*REPORTERS))):
    return render(request, "incident_new.html", user, severities=workflow.SEVERITIES)


@router.post("/new")
def new_incident(user: CurrentUser = Depends(require_role(*REPORTERS)),
                 _csrf: None = Depends(verify_csrf),
                 form: ReportForm = Depends(form_model(ReportForm))):
    with get_conn(user) as conn:
        incident_id = workflow.apply_action(conn, user, None, "report", **form.model_dump())
        log_action(conn, user, "incident.report", incident_id)
    return _back(incident_id)


@router.get("/{incident_id}")
def incident_detail(request: Request, incident_id: int,
                    user: CurrentUser = Depends(require_role(*VIEWERS))):
    with get_conn(user) as conn:
        incident = conn.execute(
            """SELECT i.id, i.title, i.description, i.severity, i.category, i.status,
                      i.handoff_note, i.created_at, i.updated_at,
                      i.deleted_at IS NOT NULL AS is_deleted,
                      r.display_name AS reporter_name, o.display_name AS owner_name
                 FROM incidents i
                 JOIN users r ON r.id = i.reporter_id
                 LEFT JOIN users o ON o.id = i.owner_id
                WHERE i.id = %s""",
            (incident_id,),
        ).fetchone()
        if incident is None:          # missing, or row-level security hides it
            raise HTTPException(status_code=404)
        notes = conn.execute(
            """SELECT n.body, n.created_at, a.display_name AS author_name
                 FROM incident_notes n JOIN users a ON a.id = n.author_id
                WHERE n.incident_id = %s ORDER BY n.created_at""",
            (incident_id,),
        ).fetchall()
        evidence = []
        if user.role in ("ir_lead", "manager"):      # L1 has no grant on evidence
            evidence = conn.execute(
                """SELECT filename, sha256, size_bytes, added_at
                     FROM evidence WHERE incident_id = %s ORDER BY added_at""",
                (incident_id,),
            ).fetchall()
    actions = ([] if incident["is_deleted"] else
               workflow.allowed_actions(user.role, incident["status"], incident["severity"]))
    return render(request, "incident_detail.html", user, incident=incident, notes=notes,
                  evidence=evidence, actions=actions, severities=workflow.SEVERITIES)


# ---- workflow actions --------------------------------------------------------
# triage and escalate are the worked examples (CLAUDE.md section 7).

@router.post("/{incident_id}/triage")
def triage(incident_id: int, user: CurrentUser = Depends(require_role("l1_analyst", "ir_lead")),
           _csrf: None = Depends(verify_csrf),
           form: TriageForm = Depends(form_model(TriageForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "triage", note=form.note)
        log_action(conn, user, "incident.triage", incident_id)
    return _back(incident_id)


@router.post("/{incident_id}/escalate")
def escalate(incident_id: int, user: CurrentUser = Depends(require_role("l1_analyst")),
             _csrf: None = Depends(verify_csrf),
             form: EscalateForm = Depends(form_model(EscalateForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "escalate", **form.model_dump())
        log_action(conn, user, "incident.escalate", incident_id,
                   detail={"severity": form.severity, "category": form.category})
    return _back(incident_id)


# TODO(backend teammate): the routes below work, but need inline form errors and
# tests for the happy path. Follow triage/escalate above.

@router.post("/{incident_id}/false-positive")
def false_positive(incident_id: int,
                   user: CurrentUser = Depends(require_role("l1_analyst", "ir_lead")),
                   _csrf: None = Depends(verify_csrf),
                   form: NoteForm = Depends(form_model(NoteForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "false_positive", note=form.note)
        log_action(conn, user, "incident.false_positive", incident_id)
    return _back(incident_id)


@router.post("/{incident_id}/take")
def take(incident_id: int, user: CurrentUser = Depends(require_role("ir_lead")),
         _csrf: None = Depends(verify_csrf),
         form: EmptyForm = Depends(form_model(EmptyForm))):
    # TODO(backend teammate): "assign to another IR lead" needs a picker (see SECURITY-TODO in workflow).
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "take")
        log_action(conn, user, "incident.take", incident_id)
    return _back(incident_id)


@router.post("/{incident_id}/resolve")
def resolve(incident_id: int, user: CurrentUser = Depends(require_role("ir_lead")),
            _csrf: None = Depends(verify_csrf),
            form: NoteForm = Depends(form_model(NoteForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "resolve", note=form.note)
        log_action(conn, user, "incident.resolve", incident_id)
    return _back(incident_id)


@router.post("/{incident_id}/close")
def close(incident_id: int, user: CurrentUser = Depends(require_role("ir_lead")),
          _csrf: None = Depends(verify_csrf),
          form: EmptyForm = Depends(form_model(EmptyForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "close")
        log_action(conn, user, "incident.close", incident_id)
    return _back(incident_id)


@router.post("/{incident_id}/reopen")
def reopen(incident_id: int, user: CurrentUser = Depends(require_role("ir_lead")),
           _csrf: None = Depends(verify_csrf),
           form: ReopenForm = Depends(form_model(ReopenForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "reopen", reason=form.reason)
        log_action(conn, user, "incident.reopen", incident_id)
    return _back(incident_id)


@router.post("/{incident_id}/delete")
def soft_delete(incident_id: int, user: CurrentUser = Depends(require_role("ir_lead")),
                _csrf: None = Depends(verify_csrf),
                form: EmptyForm = Depends(form_model(EmptyForm))):
    # TODO(backend teammate): ask for confirmation on the page before posting.
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "soft_delete")
        log_action(conn, user, "incident.soft_delete", incident_id)
    return RedirectResponse("/incidents", status_code=303)
