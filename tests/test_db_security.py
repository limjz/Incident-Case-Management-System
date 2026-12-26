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
    with get_conn(other) as conn:                     # the seed has one analyst, so make the case here
        row = conn.execute("SELECT id FROM incidents WHERE picked_up_by IS NULL AND status = 'new' "
                           "AND deleted_at IS NULL LIMIT 1").fetchone()
        assert row, "seed data has no case in the L1 pool"
        conn.execute("UPDATE incidents SET picked_up_by = %s WHERE id = %s", (other.id, row["id"]))
        conn.execute("INSERT INTO incident_notes (incident_id, author_id, body) VALUES (%s, %s, 'x')",
                     (row["id"], other.id))
    with get_conn(users["l1_analyst"]) as conn:
        assert conn.execute("SELECT id FROM incidents WHERE id = %s", (row["id"],)).fetchone() is None
        assert conn.execute("SELECT count(*) AS n FROM incident_notes WHERE incident_id = %s",
                            (row["id"],)).fetchone()["n"] == 0
        assert conn.execute("UPDATE incidents SET status = 'triaged' WHERE id = %s",
                            (row["id"],)).rowcount == 0


def test_l1_must_pick_up_a_pool_case_before_changing_it(users):
    with get_conn(users["l1_analyst"]) as conn:       # the pool is visible to every analyst
        row = conn.execute("SELECT id FROM incidents WHERE picked_up_by IS NULL AND status = 'new' "
                           "LIMIT 1").fetchone()
    assert row, "seed data has no case in the L1 pool"
    me, other = users["l1_analyst"].id, users["l1_analyst_2"].id
    for statement, params in (
            ("UPDATE incidents SET status = 'triaged' WHERE id = %s", (row["id"],)),
            ("UPDATE incidents SET status = 'triaged', picked_up_by = %s WHERE id = %s", (me, row["id"])),
            ("UPDATE incidents SET picked_up_by = %s WHERE id = %s", (other, row["id"])),
            ("INSERT INTO incident_notes (incident_id, author_id, body) VALUES (%s, %s, 'x')",
             (row["id"], me))):
        with pytest.raises((psycopg.errors.CheckViolation, psycopg.errors.InsufficientPrivilege)):
            with get_conn(users["l1_analyst"]) as conn:
                conn.execute(statement, params)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with get_conn(users["ir_lead"]) as conn:
            conn.execute("UPDATE incidents SET picked_up_by = %s WHERE id = %s", (me, row["id"]))


def test_admin_cannot_read_incidents(users):
    for table in ("incidents", "incident_notes", "evidence"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with get_conn(users["admin"]) as conn:
                conn.execute(f"SELECT * FROM {table}")   # table name from the fixed list above


def test_admin_cannot_read_password_hashes(users):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with get_conn(users["admin"]) as conn:
            conn.execute("SELECT password_hash FROM users")


def test_admin_cannot_change_users_directly(users):
    """Only the account_* functions work, so the manager's approval cannot be skipped."""
    for statement in ("UPDATE users SET role = 'admin'", "UPDATE users SET is_active = true",
                      "INSERT INTO users (username) VALUES ('x')", "SELECT must_change_password FROM users"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with get_conn(users["admin"]) as conn:
                conn.execute(statement)


def test_nobody_can_insert_audit_rows_directly(users):
    for role in ("l1_analyst", "ir_lead", "manager", "admin"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with get_conn(users[role]) as conn:
                conn.execute("INSERT INTO audit_log (action, outcome) VALUES ('x', 'allowed')")


def test_login_account_cannot_read_tables():
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with get_login_conn() as conn:
            conn.execute("SELECT * FROM users")


def test_trigger_rejects_invalid_status_jump(users):
    with get_conn(users["ir_lead"]) as conn:
        row = conn.execute("SELECT id FROM incidents WHERE status = 'new' LIMIT 1").fetchone()
    with pytest.raises(psycopg.errors.CheckViolation):
        with get_conn(users["ir_lead"]) as conn:
            conn.execute("UPDATE incidents SET status = 'closed' WHERE id = %s", (row["id"],))


def test_delete_without_a_reason_is_refused(users):
    with get_conn(users["ir_lead"]) as conn:
        row = conn.execute("SELECT id FROM incidents WHERE deleted_at IS NULL LIMIT 1").fetchone()
    for statement in ("SELECT incident_delete(%s, '  ')",
                      "UPDATE incidents SET deleted_at = now() WHERE id = %s"):
        with pytest.raises(psycopg.errors.CheckViolation):
            with get_conn(users["ir_lead"]) as conn:
                conn.execute(statement, (row["id"],))


def test_trigger_freezes_closed_incidents(users):
    with get_conn(users["ir_lead"]) as conn:
        row = conn.execute("SELECT id FROM incidents WHERE status = 'closed' "
                           "AND deleted_at IS NULL LIMIT 1").fetchone()
    with pytest.raises(psycopg.errors.CheckViolation):
        with get_conn(users["ir_lead"]) as conn:
            conn.execute("UPDATE incidents SET severity = 'low', category = 'changed' WHERE id = %s",
                         (row["id"],))


def test_no_account_can_rewrite_the_report(users):
    for role in ("l1_analyst", "ir_lead"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            with get_conn(users[role]) as conn:
                conn.execute("UPDATE incidents SET title = 'changed'")


def test_ir_lead_cannot_delete_rows(users):
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        with get_conn(users["ir_lead"]) as conn:
            conn.execute("DELETE FROM incidents WHERE id = -1")
