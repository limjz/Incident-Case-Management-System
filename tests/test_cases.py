"""Case flows end to end: evidence, ownership, false positives, reopen and soft delete."""
import hashlib
import re

import pytest

from app.db import get_conn
from tests.conftest import needs_db

pytestmark = needs_db


@pytest.fixture
def post(client):
    """post(token, path, **fields) -> status code, without following the redirect."""
    def _post(token: str, path: str, files=None, **fields) -> int:
        return client.post(path, data={"csrf_token": token, **fields}, files=files,
                           follow_redirects=False).status_code
    return _post


def _report(client, token: str, severity: str, pick_up: bool = True) -> str:
    r = client.post("/incidents/new", data={
        "csrf_token": token, "title": "Test case", "description": "Seen from 192.0.2.7",
        "severity": severity, "personal_data_involved": "true"}, follow_redirects=False)
    assert r.status_code == 303
    path = r.headers["location"]
    if pick_up:
        assert client.post(f"{path}/pick-up", data={"csrf_token": token},
                           follow_redirects=False).status_code == 303
    return path


def _escalated(client, login, post, severity: str = "medium") -> str:
    token = login("l1_analyst")
    path = _report(client, token, severity)
    if severity in ("high", "critical"):
        assert post(token, f"{path}/evidence", files={"file": ("a.log", b"x")}, description="log") == 303
    assert post(token, f"{path}/escalate", severity=severity, category="malware", handoff_note="help") == 303
    return path


def _row(users, path: str) -> dict:
    with get_conn(users["ir_lead"]) as conn:
        return conn.execute("SELECT * FROM incidents WHERE id = %s", (int(path.rsplit("/", 1)[1]),)).fetchone()


def _audit(users, path: str) -> list[dict]:
    with get_conn(users["manager"]) as conn:
        return conn.execute(
            """SELECT action, actor_id, outcome, detail FROM audit_log
                WHERE target_type = 'incident' AND target_id = %s ORDER BY id""",
            (int(path.rsplit("/", 1)[1]),)).fetchall()


def test_full_case_with_take_over_and_reopen(client, login, post, users):
    path = _escalated(client, login, post, "high")
    row = _row(users, path)
    assert row["escalated_at"] and row["assigned_to"] is None
    assert re.fullmatch(r"INC-\d{4}-\d{4,}", row["incident_code"])

    token = login("ir_lead")
    assert post(token, f"{path}/take") == 303
    assert _row(users, path)["assigned_to"] == users["ir_lead"].id

    token = login("ir.lead2")                       # not the owner
    assert post(token, f"{path}/resolve", note="done") == 409
    assert post(token, f"{path}/false-positive", note="benign") == 409
    assert post(token, f"{path}/take-over", reason="lead 1 is on leave") == 303
    assert post(token, f"{path}/resolve", note="Blocked the sender") == 303
    row = _row(users, path)
    assert row["resolved_by"] == users["ir_lead_2"].id and row["resolved_at"]
    assert row["resolution_summary"] == "Blocked the sender"
    assert post(token, f"{path}/close") == 303

    token = login("ir_lead")
    assert post(token, f"{path}/close") == 409      # already closed
    assert post(token, f"{path}/reopen", reason="seen again") == 303
    row = _row(users, path)
    assert (row["status"], row["assigned_to"]) == ("investigating", users["ir_lead"].id)
    assert row["resolution_summary"] is None and row["resolved_by"] is None
    page = client.get(path).text                    # the earlier outcome is still in the notes
    assert "Blocked the sender" in page and "Reopened: seen again" in page

    assert [a["action"].split(".")[1] for a in _audit(users, path)] == [
        "report", "pick_up", "add_evidence", "escalate", "take", "take_over", "resolve", "close", "reopen"]


def test_l1_pool_pick_up_and_return(client, login, post, users):
    token = login("l1_analyst")
    path = _report(client, token, "low", pick_up=False)
    assert _row(users, path)["picked_up_by"] is None              # reporting does not own it
    assert post(token, f"{path}/triage", note="x") == 409         # pick it up first

    token = login("l1.analyst2")                                  # any analyst sees the pool
    assert f'href="{path}"' in client.get("/incidents?view=pool").text
    assert post(token, f"{path}/pick-up") == 303
    assert _row(users, path)["picked_up_by"] == users["l1_analyst_2"].id
    assert f'href="{path}"' in client.get("/incidents?view=mine").text
    assert f'href="{path}"' not in client.get("/incidents?view=pool").text
    assert post(token, f"{path}/pick-up") == 409                  # already theirs
    assert post(token, f"{path}/triage", note="Header looks forged") == 303

    token = login("l1_analyst")                                   # gone, even for the reporter
    assert client.get(path).status_code == 404
    assert post(token, f"{path}/pick-up") == 409
    assert post(token, f"{path}/return", reason="x") == 409

    token = login("l1.analyst2")
    assert post(token, f"{path}/return") == 400                   # needs a reason
    assert post(token, f"{path}/return", reason="End of my shift") == 303
    row = _row(users, path)
    assert (row["status"], row["picked_up_by"]) == ("new", None)  # as when it was reported

    token = login("l1_analyst")
    page = client.get(path).text                                  # a fresh case for the next analyst
    assert "Header looks forged" not in page and "End of my shift" not in page
    assert post(token, f"{path}/pick-up") == 303
    assert "Header looks forged" not in client.get(path).text
    assert post(token, f"{path}/return", reason="Not mine") == 303

    token = login("l1.analyst2")                                  # the same analyst gets their work back
    assert post(token, f"{path}/pick-up") == 303
    assert "Header looks forged" in client.get(path).text
    assert post(token, f"{path}/return", reason="Handing on") == 303
    with get_conn(users["manager"]) as conn:                      # nothing was deleted
        assert conn.execute("SELECT count(*) AS n FROM incident_notes WHERE incident_id = %s",
                            (int(path.rsplit("/", 1)[1]),)).fetchone()["n"] == 1

    token = login("l1_analyst")
    assert post(token, f"{path}/pick-up") == 303
    assert post(token, f"{path}/escalate", severity="low", category="phishing", handoff_note="x") == 303
    assert post(token, f"{path}/return", reason="too late") == 409
    assert client.get(path).status_code == 200                    # still readable after escalation
    login("ir_lead")
    assert f'href="{path}"' in client.get("/incidents?view=pool").text
    assert [a["action"].split(".")[1] for a in _audit(users, path)] == [
        "report", "pick_up", "triage", "return_to_pool", "pick_up", "return_to_pool",
        "pick_up", "return_to_pool", "pick_up", "escalate"]
    assert _audit(users, path)[3]["detail"]["reason"] == "End of my shift"   # the reason lives here


def test_ir_return_to_pool_starts_fresh(client, login, post, users):
    path = _escalated(client, login, post, "high")
    token = login("ir_lead")
    assert post(token, f"{path}/take") == 303
    assert post(token, f"{path}/evidence", files={"file": ("ir.log", b"lead one")}, description="pcap") == 303

    token = login("ir.lead2")                                     # only the owner may return it
    assert post(token, f"{path}/return-to-ir-pool", reason="x") == 409
    token = login("l1_analyst")
    assert post(token, f"{path}/return-to-ir-pool", reason="x") == 403

    token = login("ir_lead")
    assert post(token, f"{path}/return-to-ir-pool") == 400        # needs a reason
    assert post(token, f"{path}/return-to-ir-pool", reason="Needs the network team") == 303
    row = _row(users, path)
    assert (row["status"], row["assigned_to"]) == ("escalated", None) and row["ir_returned_at"]
    assert f'href="{path}"' in client.get("/incidents?view=pool").text

    token = login("ir.lead2")                                     # sees the L1 work, not lead one's
    page = client.get(path).text
    assert "a.log" in page and ">help</blockquote>" in page and "ir.log" not in page
    assert "Needs the network team" not in page
    assert post(token, f"{path}/take") == 303
    assert post(token, f"{path}/return-to-ir-pool", reason="x") == 303
    login("ir_lead")                                              # lead one still sees their own
    assert "ir.log" in client.get(path).text
    login("manager")                                              # the manager sees everything
    assert "ir.log" in client.get(path).text
    actions = [a["action"].split(".")[1] for a in _audit(users, path)]
    assert actions.count("return_to_ir_pool") == 2


def test_incident_list_views(client, login):
    for role in ("l1_analyst", "ir_lead", "manager"):
        login(role)
        for view in ("all", "pool", "mine"):
            assert client.get(f"/incidents?view={view}").status_code == 200
        assert client.get("/incidents?view=x' OR 1=1").status_code == 400


def test_l1_false_positive_ends_a_low_case_but_not_a_high_one(client, login, post, users):
    token = login("l1_analyst")
    low, high = _report(client, token, "low"), _report(client, token, "high")
    assert post(token, f"{low}/false-positive", note="Test mail from IT") == 303
    row = _row(users, low)
    assert (row["status"], row["resolved_by"]) == ("false_positive", users["l1_analyst"].id)
    assert row["resolution_summary"] == "Test mail from IT"
    assert post(token, f"{high}/false-positive", note="Test mail from IT") == 409


def test_ir_lead_false_positive_from_the_queue(client, login, post, users):
    path = _escalated(client, login, post, "critical")
    token = login("ir_lead")
    assert post(token, f"{path}/false-positive", note="Planned test") == 303
    row = _row(users, path)
    assert (row["status"], row["assigned_to"]) == ("false_positive", users["ir_lead"].id)


def test_ir_lead_cannot_triage_or_report(client, login, post):
    token = login("l1_analyst")
    path = _report(client, token, "low")
    token = login("ir_lead")
    assert post(token, f"{path}/triage", note="x") == 403
    assert post(token, f"{path}/false-positive", note="x") == 409      # not escalated yet


def test_soft_delete_needs_a_reason_and_hides_the_case_from_l1(client, login, post, users):
    path = _escalated(client, login, post)
    token = login("ir_lead")
    assert post(token, f"{path}/delete") == 400
    assert post(token, f"{path}/delete", reason="  ") == 400
    assert post(token, f"{path}/delete", reason="Duplicate report") == 303
    assert client.get(path).status_code == 200                          # IR lead still sees it
    assert post(token, f"{path}/take") == 409
    deletes = [a for a in _audit(users, path) if a["action"] == "incident.soft_delete"]
    assert len(deletes) == 1                                            # written once, by the database
    assert deletes[0]["actor_id"] == users["ir_lead"].id
    assert deletes[0]["detail"]["reason"] == "Duplicate report"
    login("l1_analyst")                                                  # gone for L1
    assert client.get(path).status_code == 404
    assert f'href="{path}"' not in client.get("/incidents").text
    login("manager")                                                     # oversight still sees it
    page = client.get(path).text
    assert "chip-deleted" in page and f'href="{path}"' in client.get("/incidents").text
    assert f'href="{path}"' not in client.get("/incidents?view=pool").text


# ---- evidence ------------------------------------------------------------------

def test_evidence_download(client, login, post, users):
    token = login("l1_analyst")
    path = _report(client, token, "low")
    content = b"<script>alert(1)</script>"
    assert post(token, f"{path}/evidence", files={"file": ("../../e vil\u00e9.html", content, "text/html")},
                description="page") == 303
    page = client.get(path).text
    assert hashlib.sha256(content).hexdigest() in page
    link = re.search(rf'{path}/evidence/\d+', page).group(0)

    for role in ("l1_analyst", "ir_lead", "manager"):
        login(role)
        r = client.get(link)
        assert r.status_code == 200 and r.content == content
        assert r.headers["content-type"] == "application/octet-stream"
        assert r.headers["content-disposition"] == "attachment; filename*=UTF-8''e%20vil%C3%A9.html"
        assert r.headers["x-content-type-options"] == "nosniff"
    login("l1.analyst2")                             # another analyst's case
    assert client.get(link).status_code == 404
    login("manager")
    other = client.get("/incidents").text
    other_path = next(p for p in re.findall(r'href="(/incidents/\d+)"', other) if p != path)
    assert client.get(other_path + "/evidence/" + link.rsplit("/", 1)[1]).status_code == 404
    assert [a["action"] for a in _audit(users, path)].count("incident.download_evidence") == 3


def test_evidence_is_refused(client, login, post):
    token = login("l1_analyst")
    path = _report(client, token, "low")
    url = f"{path}/evidence"
    limit = 5 * 1024 * 1024
    assert post(token, url, description="no file") == 400
    assert post(token, url, files={"file": ("a.txt", b"")}, description="empty") == 400
    assert post(token, url, files={"file": ("a.txt", b"x")}) == 400                       # no description
    assert post(token, url, files={"file": ("a.txt", b"x")}, description="d", status="closed") == 400
    assert post(token, url, files={"file": ("a.bin", b"x" * (limit + 1))}, description="d") == 413
    assert post(token, url, files={"file": ("a.bin", b"x" * (limit * 2))}, description="d") == 413
    assert post("wrong", url, files={"file": ("a.txt", b"x")}, description="d") == 403
    assert post(token, url, files={"file": ("a.bin", b"x" * limit)}, description="exactly 5 MB") == 303
