-- Database accounts and least-privilege grants. Junzhao only.
-- Run by the owner account through scripts/init_db.py, after schema.sql.
-- The roles are created here WITHOUT a password. init_db.py then sets each password
-- from its DB_PASS_* variable with psycopg.sql.Literal. No secret lives in this file.

DO $$
DECLARE
    r text;
BEGIN
    FOREACH r IN ARRAY ARRAY['app_login', 'app_l1_analyst', 'app_ir_lead', 'app_manager', 'app_admin'] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION', r);
        END IF;
    END LOOP;
END;
$$;

-- Start from nothing.
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO app_login, app_l1_analyst, app_ir_lead, app_manager, app_admin',
                   current_database());
END;
$$;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES    IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO app_login, app_l1_analyst, app_ir_lead, app_manager, app_admin;

-- Login lookup: the only thing app_login can do.
CREATE FUNCTION auth_lookup(p_username text)
RETURNS TABLE (id integer, username text, display_name text, role text,
               password_hash text, is_active boolean)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT u.id, u.username::text, u.display_name::text, u.role::text,
           u.password_hash::text, u.is_active
      FROM public.users u
     WHERE u.username = p_username;
$$;
REVOKE ALL ON FUNCTION auth_lookup(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION auth_lookup(text) TO app_login;

-- l1_analyst
GRANT SELECT, INSERT, UPDATE ON incidents      TO app_l1_analyst;
GRANT SELECT, INSERT         ON incident_notes TO app_l1_analyst;
GRANT INSERT                 ON audit_log      TO app_l1_analyst;

-- ir_lead (no DELETE anywhere)
GRANT SELECT, INSERT, UPDATE ON incidents, incident_notes, evidence TO app_ir_lead;
GRANT INSERT                 ON audit_log TO app_ir_lead;

-- manager (read-only on case data)
GRANT SELECT ON incidents, incident_notes, evidence, audit_log TO app_manager;
-- SECURITY-TODO(junzhao): approved deviation #1. INSERT on audit_log so a manager's
-- denied (403) attempts can be audited. Still no UPDATE/DELETE.
GRANT INSERT ON audit_log TO app_manager;

-- admin: user accounts and counts only, never incident content or password hashes
GRANT INSERT, UPDATE ON users TO app_admin;
GRANT SELECT (id, username, email, display_name, role, is_active, created_at) ON users TO app_admin;
GRANT INSERT ON audit_log    TO app_admin;
GRANT SELECT ON system_stats TO app_admin;

-- SECURITY-TODO(junzhao): approved deviation #2. Display names for reporter/owner/author
-- columns in the case pages. No password_hash, role or is_active.
GRANT SELECT (id, display_name) ON users TO app_l1_analyst, app_ir_lead, app_manager;

-- SECURITY-TODO(junzhao): approved deviation #3. serial ids need USAGE on their sequence
-- for every role that INSERTs. Switching to identity columns would remove this.
GRANT USAGE ON SEQUENCE incidents_id_seq, incident_notes_id_seq TO app_l1_analyst, app_ir_lead;
GRANT USAGE ON SEQUENCE evidence_id_seq TO app_ir_lead;
GRANT USAGE ON SEQUENCE users_id_seq    TO app_admin;
GRANT USAGE ON SEQUENCE audit_log_id_seq TO app_l1_analyst, app_ir_lead, app_manager, app_admin;

-- Nobody gets UPDATE or DELETE on audit_log, and only the owner can TRUNCATE:
-- no GRANT above includes them.
