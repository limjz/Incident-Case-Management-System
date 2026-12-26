"""Incident pages and one small route per workflow action."""
from typing import Literal
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse, Response

from app.audit import log_action
from app.auth import CurrentUser, require_role, verify_csrf
from app.db import get_conn
from app.routes.forms import (EmptyForm, EscalateForm, NoteForm, ReasonForm, ReportForm,
                              TriageForm, evidence_form, form_model, limit_upload)
from app.services import workflow
from app.web import render

router = APIRouter(prefix="/incidents")

VIEWERS = ("l1_analyst", "ir_lead", "manager")
INVESTIGATORS = ("l1_analyst", "ir_lead")


def _back(incident_id: int) -> RedirectResponse:
    return RedirectResponse(f"/incidents/{incident_id}", status_code=303)


# ---- pages -----------------------------------------------------------------

@router.get("")
def list_incidents(request: Request, view: Literal["all", "pool", "mine"] = "all",
                   user: CurrentUser = Depends(require_role(*VIEWERS))):
    # Row-level security already limits the rows. view only narrows the list: L1 has the L1 pool,
    # the IR lead has the IR pool, and the manager sees both pools together.
    with get_conn(user) as conn:
        incidents = conn.execute(
            """SELECT i.id, i.incident_code, i.title, i.status, i.severity, i.reported_at,
                      p.display_name AS analyst_name, o.display_name AS owner_name,
                      i.deleted_at IS NOT NULL AS is_deleted
                 FROM incidents i
                 LEFT JOIN users p ON p.id = i.picked_up_by
                 LEFT JOIN users o ON o.id = i.assigned_to
                WHERE %(view)s = 'all'
                   OR (%(view)s = 'mine' AND %(me)s IN (i.picked_up_by, i.assigned_to))
                   OR (%(view)s = 'pool' AND i.deleted_at IS NULL
                       AND ((%(role)s <> 'ir_lead' AND i.picked_up_by IS NULL)
                         OR (%(role)s <> 'l1_analyst' AND i.status = 'escalated')))
                ORDER BY i.updated_at DESC
                LIMIT 200""",   # ponytail: fixed limit, add paging when lists outgrow it
            {"view": view, "me": user.id, "role": user.role},
        ).fetchall()
    views = ["all", "pool"] if user.role == "manager" else ["all", "pool", "mine"]
    return render(request, "incidents_list.html", user, incidents=incidents, view=view, views=views)


@router.get("/new")
def new_incident_page(request: Request, user: CurrentUser = Depends(require_role("l1_analyst"))):
    return render(request, "incident_new.html", user, severities=workflow.SEVERITIES)


@router.post("/new")
def new_incident(user: CurrentUser = Depends(require_role("l1_analyst")),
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
            """SELECT i.id, i.incident_code, i.title, i.description, i.severity, i.category,
                      i.personal_data_involved, i.status, i.handoff_note, i.resolution_summary,
                      i.reported_at, i.escalated_at, i.resolved_at, i.updated_at,
                      i.picked_up_by, i.assigned_to,
                      i.deleted_at IS NOT NULL AS is_deleted,
                      r.display_name AS reporter_name, p.display_name AS analyst_name,
                      o.display_name AS owner_name,
                      s.display_name AS resolver_name
                 FROM incidents i
                 JOIN users r ON r.id = i.reported_by
                 LEFT JOIN users p ON p.id = i.picked_up_by
                 LEFT JOIN users o ON o.id = i.assigned_to
                 LEFT JOIN users s ON s.id = i.resolved_by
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
        evidence = conn.execute(                     # never the content: see download_evidence
            """SELECT e.id, e.filename, e.description, e.sha256, e.size_bytes, e.added_at,
                      a.display_name AS added_by_name
                 FROM evidence e JOIN users a ON a.id = e.added_by
                WHERE e.incident_id = %s ORDER BY e.added_at""",
            (incident_id,),
        ).fetchall()
    actions = ([] if incident["is_deleted"] else
               workflow.allowed_actions(user.role, incident["status"], incident["severity"],
                                        is_owner=workflow.is_case_owner(user, incident)))
    return render(request, "incident_detail.html", user, incident=incident, notes=notes,
                  evidence=evidence, actions=actions, severities=workflow.SEVERITIES)


# ---- evidence ----------------------------------------------------------------

@router.post("/{incident_id}/evidence")
def add_evidence(incident_id: int, user: CurrentUser = Depends(require_role(*INVESTIGATORS)),
                 _size: None = Depends(limit_upload),
                 _csrf: None = Depends(verify_csrf),
                 form: dict = Depends(evidence_form)):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "add_evidence", **form)
        log_action(conn, user, "incident.add_evidence", incident_id,
                   detail={"filename": form["filename"], "size_bytes": len(form["content"])})
    return _back(incident_id)


@router.get("/{incident_id}/evidence/{evidence_id}")
def download_evidence(incident_id: int, evidence_id: int,
                      user: CurrentUser = Depends(require_role(*VIEWERS))):
    with get_conn(user) as conn:
        row = conn.execute(
            "SELECT filename, content FROM evidence WHERE id = %s AND incident_id = %s",
            (evidence_id, incident_id)).fetchone()
        if row is None:              # missing, or row-level security hides it
            raise HTTPException(status_code=404)
        log_action(conn, user, "incident.download_evidence", incident_id,
                   detail={"evidence_id": evidence_id, "filename": row["filename"]})
    # Evidence may be malware: always a download, never shown or run by the browser.
    return Response(row["content"], media_type="application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(row['filename'], safe='')}",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    })


# ---- workflow actions --------------------------------------------------------
# triage and escalate are the worked examples (CLAUDE.md section 7).

@router.post("/{incident_id}/pick-up")
def pick_up(incident_id: int, user: CurrentUser = Depends(require_role("l1_analyst")),
            _csrf: None = Depends(verify_csrf),
            form: EmptyForm = Depends(form_model(EmptyForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "pick_up")
        log_action(conn, user, "incident.pick_up", incident_id)
    return _back(incident_id)


@router.post("/{incident_id}/return")
def return_to_pool(incident_id: int, user: CurrentUser = Depends(require_role("l1_analyst")),
                   _csrf: None = Depends(verify_csrf),
                   form: ReasonForm = Depends(form_model(ReasonForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "return_to_pool", reason=form.reason)
        log_action(conn, user, "incident.return_to_pool", incident_id, detail={"reason": form.reason})
    return _back(incident_id)


@router.post("/{incident_id}/triage")
def triage(incident_id: int, user: CurrentUser = Depends(require_role("l1_analyst")),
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
                   detail={"severity": form.severity, "category": form.category,
                           "personal_data_involved": form.personal_data_involved})
    return _back(incident_id)


@router.post("/{incident_id}/false-positive")
def false_positive(incident_id: int,
                   user: CurrentUser = Depends(require_role(*INVESTIGATORS)),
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
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "take")
        log_action(conn, user, "incident.take", incident_id)
    return _back(incident_id)


@router.post("/{incident_id}/take-over")
def take_over(incident_id: int, user: CurrentUser = Depends(require_role("ir_lead")),
              _csrf: None = Depends(verify_csrf),
              form: ReasonForm = Depends(form_model(ReasonForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "take_over", reason=form.reason)
        log_action(conn, user, "incident.take_over", incident_id, detail={"reason": form.reason})
    return _back(incident_id)


@router.post("/{incident_id}/return-to-ir-pool")
def return_to_ir_pool(incident_id: int, user: CurrentUser = Depends(require_role("ir_lead")),
                      _csrf: None = Depends(verify_csrf),
                      form: ReasonForm = Depends(form_model(ReasonForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "return_to_ir_pool", reason=form.reason)
        log_action(conn, user, "incident.return_to_ir_pool", incident_id, detail={"reason": form.reason})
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
           form: ReasonForm = Depends(form_model(ReasonForm))):
    with get_conn(user) as conn:
        workflow.apply_action(conn, user, incident_id, "reopen", reason=form.reason)
        log_action(conn, user, "incident.reopen", incident_id, detail={"reason": form.reason})
    return _back(incident_id)


@router.post("/{incident_id}/delete")
def soft_delete(incident_id: int, user: CurrentUser = Depends(require_role("ir_lead")),
                _csrf: None = Depends(verify_csrf),
                form: ReasonForm = Depends(form_model(ReasonForm))):
    with get_conn(user) as conn:     # the database writes this audit row itself
        workflow.apply_action(conn, user, incident_id, "soft_delete", reason=form.reason)
    return RedirectResponse("/incidents", status_code=303)
