"""The database refuses what a role must never do, even if the app has a bug.

These connect through app.db.get_conn with each role's own database account.
"""
import psycopg
import pytest

from app.db import get_conn, get_login_conn
from tests.conftest import needs_db

pytestmark = needs_db


@pytest.mark.parametrize("statement", [
    "UPDATE audit_log SET action = 'tampered'",
    "DELETE FROM audit_log",
    "TRUNCATE audit_log",
])
def test_manager_cannot_change_audit_log(users, statement):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with get_conn(users["manager"]) as conn:
            conn.execute(statement)


@pytest.mark.parametrize("role", ["l1_analyst", "ir_lead", "admin"])
def test_nobody_can_delete_audit_rows(users, role):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with get_conn(users[role]) as conn:
            conn.execute("DELETE FROM audit_log")


def test_l1_cannot_see_other_analysts_incident(users):
    other = users["l1_analyst_2"]
    with get_conn(users["ir_lead"]) as conn:
        row = conn.execute("SELECT id FROM incidents WHERE reporter_id = %s LIMIT 1",
                           (other.id,)).fetchone()
    assert row, "seed data has no incident reported by l1.analyst2"
    with get_conn(users["l1_analyst"]) as conn:
        assert conn.execute("SELECT id FROM incidents WHERE id = %s", (row["id"],)).fetchone() is None
        assert conn.execute("SELECT count(*) AS n FROM incident_notes WHERE incident_id = %s",
                            (row["id"],)).fetchone()["n"] == 0
        assert conn.execute("UPDATE incidents SET title = 'x' WHERE id = %s",
                            (row["id"],)).rowcount == 0


def test_admin_cannot_read_incidents(users):
    for table in ("incidents", "incident_notes", "evidence"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with get_conn(users["admin"]) as conn:
                conn.execute(f"SELECT * FROM {table}")   # table name from the fixed list above


def test_admin_cannot_read_password_hashes(users):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with get_conn(users["admin"]) as conn:
            conn.execute("SELECT password_hash FROM users")


def test_login_account_can_only_run_auth_lookup():
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with get_login_conn() as conn:
            conn.execute("SELECT * FROM users")


def test_trigger_rejects_invalid_status_jump(users):
    with get_conn(users["ir_lead"]) as conn:
        row = conn.execute("SELECT id FROM incidents WHERE status = 'new' LIMIT 1").fetchone()
    with pytest.raises(psycopg.errors.CheckViolation):
        with get_conn(users["ir_lead"]) as conn:
            conn.execute("UPDATE incidents SET status = 'closed' WHERE id = %s", (row["id"],))


def test_trigger_freezes_closed_incidents(users):
    with get_conn(users["ir_lead"]) as conn:
        row = conn.execute("SELECT id FROM incidents WHERE status = 'closed' "
                           "AND deleted_at IS NULL LIMIT 1").fetchone()
    with pytest.raises(psycopg.errors.CheckViolation):
        with get_conn(users["ir_lead"]) as conn:
            conn.execute("UPDATE incidents SET title = 'changed' WHERE id = %s", (row["id"],))


def test_ir_lead_cannot_delete_rows(users):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with get_conn(users["ir_lead"]) as conn:
            conn.execute("DELETE FROM incidents WHERE id = -1")
