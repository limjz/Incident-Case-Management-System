"""Every route: allowed roles get through, every other role gets 403, anonymous gets /login.

POSTs use incident 999999 (does not exist) and empty forms, so allowed roles get
400/409 from validation or the workflow, never a data change.
"""
import pytest

from tests.conftest import ROLES, needs_db

pytestmark = needs_db

ALL = set(ROLES)
VIEW = {"l1_analyst", "ir_lead", "manager"}
L1 = {"l1_analyst"}
WORKERS = {"l1_analyst", "ir_lead"}
MISSING = 999999

GET_ROUTES = [
    ("/", ALL),
    ("/dashboard", ALL),
    ("/incidents", VIEW),
    ("/incidents/new", L1),
    (f"/incidents/{MISSING}", VIEW),     # allowed roles get 404, others 403
    (f"/incidents/{MISSING}/evidence/1", VIEW),
    ("/audit", {"manager"}),
    ("/users", {"admin"}),
    ("/approvals", {"manager"}),
    ("/password", ALL),
]
POST_ROUTES = [
    ("/incidents/new", L1),
    (f"/incidents/{MISSING}/pick-up", L1),
    (f"/incidents/{MISSING}/return", L1),
    (f"/incidents/{MISSING}/triage", L1),
    (f"/incidents/{MISSING}/evidence", WORKERS),
    (f"/incidents/{MISSING}/escalate", L1),
    (f"/incidents/{MISSING}/false-positive", WORKERS),
    (f"/incidents/{MISSING}/take", {"ir_lead"}),
    (f"/incidents/{MISSING}/return-to-ir-pool", {"ir_lead"}),
    (f"/incidents/{MISSING}/take-over", {"ir_lead"}),
    (f"/incidents/{MISSING}/resolve", {"ir_lead"}),
    (f"/incidents/{MISSING}/close", {"ir_lead"}),
    (f"/incidents/{MISSING}/reopen", {"ir_lead"}),
    (f"/incidents/{MISSING}/delete", {"ir_lead"}),
    ("/users", {"admin"}),
    (f"/users/{MISSING}/role", {"admin"}),
    (f"/users/{MISSING}/activate", {"admin"}),
    (f"/users/{MISSING}/deactivate", {"admin"}),
    (f"/approvals/{MISSING}", {"manager"}),
    ("/password", ALL),
    ("/logout", ALL),
]


def _cases(routes):
    return [(path, role, role in allowed) for path, allowed in routes for role in ROLES]


@pytest.mark.parametrize("path,role,allowed", _cases(GET_ROUTES))
def test_get(client, login, path, role, allowed):
    login(role)
    r = client.get(path, follow_redirects=False)
    if allowed:
        assert r.status_code in (200, 303, 404), r.status_code
        assert r.headers.get("location") != "/login"
    else:
        assert r.status_code == 403


@pytest.mark.parametrize("path,role,allowed", _cases(POST_ROUTES))
def test_post(client, login, path, role, allowed):
    token = login(role)
    r = client.post(path, data={"csrf_token": token}, follow_redirects=False)
    if not allowed:
        assert r.status_code == 403
    elif path == "/logout":
        assert r.status_code == 303
        assert client.get("/dashboard", follow_redirects=False).headers["location"] == "/login"
    else:
        assert r.status_code in (400, 409), r.status_code


@pytest.mark.parametrize("path", [p for p, _ in GET_ROUTES])
def test_get_anonymous_redirects_to_login(client, path):
    r = client.get(path, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


@pytest.mark.parametrize("path", [p for p, _ in POST_ROUTES])
def test_post_anonymous_redirects_to_login(client, path):
    r = client.post(path, data={}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_post_without_csrf_is_refused(client, login):
    login("l1_analyst")
    r = client.post("/incidents/new", data={"title": "t", "description": "d", "severity": "low"},
                    follow_redirects=False)
    assert r.status_code == 403
    r = client.post("/incidents/new", data={"csrf_token": "wrong", "title": "t",
                                            "description": "d", "severity": "low"},
                    follow_redirects=False)
    assert r.status_code == 403


def test_login_wrong_password_same_message(client):
    from tests.conftest import csrf_from
    texts = []
    for username in ("l1.analyst", "no.such.user"):
        token = csrf_from(client.get("/login").text)
        r = client.post("/login", data={"csrf_token": token, "username": username,
                                        "password": "definitely-wrong"})
        assert r.status_code == 401
        texts.append(r.text)
    assert texts[0] == texts[1]


def test_denied_access_is_audited(client, login, users):
    from app.db import get_conn
    manager = users["manager"]
    count = "SELECT count(*) AS n FROM audit_log WHERE action = 'access.denied' AND actor_id = %s"
    with get_conn(manager) as conn:
        before = conn.execute(count, (manager.id,)).fetchone()["n"]
    token = login("manager")
    assert client.post("/incidents/new", data={"csrf_token": token}).status_code == 403
    with get_conn(manager) as conn:
        assert conn.execute(count, (manager.id,)).fetchone()["n"] == before + 1


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_report_triage_escalate_flow(client, login, users):
    """The worked example end to end: report, triage, escalate, then L1 is read-only."""
    from app.db import get_conn
    token = login("l1_analyst")
    r = client.post("/incidents/new", data={"csrf_token": token, "title": "Test phish",
                                            "description": "Mail from 192.0.2.44", "severity": "low"},
                    follow_redirects=False)
    assert r.status_code == 303
    path = r.headers["location"]
    incident_id = int(path.rsplit("/", 1)[1])
    assert client.post(f"{path}/pick-up", data={"csrf_token": token},
                       follow_redirects=False).status_code == 303
    assert client.post(f"{path}/triage", data={"csrf_token": token, "note": "looks real"},
                       follow_redirects=False).status_code == 303
    escalation = {"csrf_token": token, "severity": "high", "category": "phishing",
                  "handoff_note": "IR please"}
    assert client.post(f"{path}/escalate", data=escalation,
                       follow_redirects=False).status_code == 409      # high needs evidence first
    assert client.post(f"{path}/evidence", data={"csrf_token": token, "description": "mail headers"},
                       files={"file": ("mail.txt", b"From: a@example.com")},
                       follow_redirects=False).status_code == 303
    assert client.post(f"{path}/escalate", data=escalation, follow_redirects=False).status_code == 303
    page = client.get(path).text
    assert "escalated" in page and "/escalate" not in page          # no actions left for L1
    assert client.post(f"{path}/false-positive", data={"csrf_token": token, "note": "x"},
                       follow_redirects=False).status_code == 409
    with get_conn(users["manager"]) as conn:
        actions = [r["action"] for r in conn.execute(
            "SELECT action FROM audit_log WHERE target_id = %s AND target_type = 'incident' "
            "ORDER BY id", (incident_id,))]
    assert actions == ["incident.report", "incident.pick_up", "incident.triage",
                       "incident.add_evidence", "incident.escalate"]


def test_output_is_escaped(client, login):
    token = login("l1_analyst")
    r = client.post("/incidents/new", data={"csrf_token": token, "title": "<script>alert(1)</script>",
                                            "description": "x", "severity": "low"})
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text
