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
GRANT USAGE ON SCHEMA public TO app_login, app_l1_analyst, app_ir_lead, app_manager, app_admin;

-- Functions -----------------------------------------------------------------
-- SECURITY DEFINER functions run as the owner, so each one checks its caller first
-- and names every table with its schema.

-- Who is calling: the user id set by app/db.py, but only if that user is active and their
-- role belongs to the database account in use. NULL otherwise, which matches no row.
CREATE FUNCTION app_actor() RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT u.id FROM public.users u
     WHERE u.id = NULLIF(current_setting('app.user_id', true), '')::int
       AND u.is_active AND 'app_' || u.role = session_user;
$$;

-- The only way for an app account to write the audit log. The caller cannot choose the
-- actor, the role or the time.
CREATE FUNCTION log_event(p_action text, p_target_type text, p_target_id integer,
                          p_outcome text, p_detail jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    actor integer := public.app_actor();
BEGIN
    IF actor IS NULL THEN
        RAISE EXCEPTION 'no active user for this account' USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO public.audit_log (actor_id, actor_role, action, target_type, target_id, outcome, detail)
    SELECT u.id, u.role, p_action, p_target_type, p_target_id, p_outcome, p_detail
      FROM public.users u WHERE u.id = actor;
END;
$$;

-- Login. app_login has no table access, only these four functions.
CREATE FUNCTION auth_lookup(p_username text)
RETURNS TABLE (id integer, username text, display_name text, role text, password_hash text,
               is_active boolean, is_locked boolean, must_change_password boolean, token_version integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT u.id, u.username::text, u.display_name::text, u.role::text, u.password_hash::text,
           u.is_active, coalesce(u.locked_until > now(), false), u.must_change_password, u.token_version
      FROM public.users u
     WHERE u.username = p_username;
$$;

-- Five wrong passwords in a row lock the account for 15 minutes. The typed username is not
-- stored when it is unknown, because people sometimes type a password there.
CREATE FUNCTION auth_record_failure(p_username text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    u public.users%ROWTYPE;
BEGIN
    UPDATE public.users
       SET failed_logins = CASE WHEN failed_logins >= 4 THEN 0 ELSE failed_logins + 1 END,
           locked_until  = CASE WHEN failed_logins >= 4 THEN now() + interval '15 minutes'
                                ELSE locked_until END
     WHERE username = p_username AND coalesce(locked_until <= now(), true)
    RETURNING * INTO u;
    IF NOT FOUND THEN
        SELECT * INTO u FROM public.users WHERE username = p_username;
    END IF;
    INSERT INTO public.audit_log (actor_id, actor_role, action, target_type, target_id, outcome, detail)
    VALUES (u.id, u.role, 'auth.login_failed', 'auth', u.id, 'denied',
            jsonb_build_object('known_user', u.id IS NOT NULL,
                               'locked', coalesce(u.locked_until > now(), false)));
END;
$$;

CREATE FUNCTION auth_record_success(p_user_id integer) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    UPDATE public.users SET failed_logins = 0, locked_until = NULL
     WHERE id = p_user_id AND is_active AND coalesce(locked_until <= now(), true);
$$;

-- False once the account is deactivated or its role or password changed after login.
CREATE FUNCTION auth_session_valid(p_user_id integer, p_token_version integer) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT EXISTS (SELECT 1 FROM public.users
                    WHERE id = p_user_id AND token_version = p_token_version AND is_active);
$$;

-- Account management. Admin has no direct write access to users. Changes that touch an
-- ir_lead, manager or admin account wait for a manager; the rest apply at once.
-- Each function returns 'done' or 'pending' and writes its own audit row.
CREATE FUNCTION account_target(p_user_id integer) RETURNS public.users
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    target public.users%ROWTYPE;
BEGIN
    IF session_user <> 'app_admin' OR public.app_actor() IS NULL THEN
        RAISE EXCEPTION 'admin only' USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF p_user_id = public.app_actor() THEN
        RAISE EXCEPTION 'you cannot change your own account here' USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT * INTO target FROM public.users WHERE id = p_user_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such user' USING ERRCODE = 'no_data_found';
    END IF;
    RETURN target;
END;
$$;

CREATE FUNCTION account_request(p_kind text, p_user_id integer, p_role text, p_hash text, p_reason text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    INSERT INTO public.account_requests (kind, target_user_id, new_role, new_password_hash, reason, requested_by)
    VALUES (p_kind, p_user_id, p_role, p_hash, p_reason, public.app_actor());
    PERFORM public.log_event('user.request_' || p_kind, 'user', p_user_id, 'allowed',
                             jsonb_strip_nulls(jsonb_build_object('new_role', p_role, 'reason', p_reason)));
    RETURN 'pending';
END;
$$;

-- Never leave the system without a manager, because nobody could approve anything.
CREATE FUNCTION account_keep_one_manager() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.role = 'manager' AND OLD.is_active AND NOT (NEW.role = 'manager' AND NEW.is_active) THEN
        PERFORM pg_advisory_xact_lock(6344);    -- two removals at once must not both pass
        IF NOT EXISTS (SELECT 1 FROM public.users
                        WHERE role = 'manager' AND is_active AND id <> OLD.id) THEN
            RAISE EXCEPTION 'the last active manager must stay' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER account_keep_one_manager BEFORE UPDATE OF role, is_active ON users
    FOR EACH ROW EXECUTE FUNCTION account_keep_one_manager();

CREATE FUNCTION account_create(p_username text, p_email text, p_display_name text,
                               p_password_hash text, p_role text, p_reason text)
RETURNS TABLE (user_id integer, result text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF session_user <> 'app_admin' OR public.app_actor() IS NULL THEN
        RAISE EXCEPTION 'admin only' USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO public.users (username, email, display_name, password_hash, role, is_active, must_change_password)
    VALUES (p_username, p_email, p_display_name, p_password_hash, p_role, p_role = 'l1_analyst', true)
    RETURNING id INTO user_id;
    PERFORM public.log_event('user.create', 'user', user_id, 'allowed',
                             jsonb_build_object('role', p_role, 'reason', p_reason));
    result := 'done';
    IF p_role <> 'l1_analyst' THEN
        result := public.account_request('activate', user_id, NULL, NULL, p_reason);
    END IF;
    RETURN NEXT;
END;
$$;

CREATE FUNCTION account_set_role(p_user_id integer, p_role text, p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    target public.users%ROWTYPE := public.account_target(p_user_id);
BEGIN
    IF target.role = p_role THEN
        RAISE EXCEPTION 'the user already has that role' USING ERRCODE = 'check_violation';
    END IF;
    -- Four roles, one unprivileged: every role change touches a privileged one.
    RETURN public.account_request('change_role', p_user_id, p_role, NULL, p_reason);
END;
$$;

CREATE FUNCTION account_reset_password(p_user_id integer, p_password_hash text, p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    target public.users%ROWTYPE := public.account_target(p_user_id);
BEGIN
    IF target.role <> 'l1_analyst' THEN
        RETURN public.account_request('reset_password', p_user_id, NULL, p_password_hash, p_reason);
    END IF;
    UPDATE public.users
       SET password_hash = p_password_hash, must_change_password = true, failed_logins = 0,
           locked_until = NULL, token_version = token_version + 1
     WHERE id = p_user_id;
    PERFORM public.log_event('user.reset_password', 'user', p_user_id, 'allowed',
                             jsonb_build_object('reason', p_reason));
    RETURN 'done';
END;
$$;

CREATE FUNCTION account_activate(p_user_id integer, p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    target public.users%ROWTYPE := public.account_target(p_user_id);
BEGIN
    IF target.is_active THEN
        RAISE EXCEPTION 'the user is already active' USING ERRCODE = 'check_violation';
    END IF;
    IF target.role <> 'l1_analyst' THEN
        RETURN public.account_request('activate', p_user_id, NULL, NULL, p_reason);
    END IF;
    UPDATE public.users SET is_active = true, token_version = token_version + 1 WHERE id = p_user_id;
    PERFORM public.log_event('user.activate', 'user', p_user_id, 'allowed',
                             jsonb_build_object('reason', p_reason));
    RETURN 'done';
END;
$$;

-- Taking access away is always immediate.
CREATE FUNCTION account_deactivate(p_user_id integer, p_reason text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    target public.users%ROWTYPE := public.account_target(p_user_id);
BEGIN
    IF NOT target.is_active THEN
        RAISE EXCEPTION 'the user is already inactive' USING ERRCODE = 'check_violation';
    END IF;
    UPDATE public.users SET is_active = false, token_version = token_version + 1 WHERE id = p_user_id;
    PERFORM public.log_event('user.deactivate', 'user', p_user_id, 'allowed',
                             jsonb_build_object('reason', p_reason));
    RETURN 'done';
END;
$$;

CREATE FUNCTION account_decide(p_request_id integer, p_approve boolean) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    actor integer := public.app_actor();
    req   public.account_requests%ROWTYPE;
BEGIN
    IF session_user <> 'app_manager' OR actor IS NULL OR p_approve IS NULL THEN
        RAISE EXCEPTION 'manager only' USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT * INTO req FROM public.account_requests
     WHERE id = p_request_id AND status = 'pending' FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no such pending request' USING ERRCODE = 'no_data_found';
    END IF;
    IF req.target_user_id = actor THEN
        RAISE EXCEPTION 'you cannot decide a request about yourself' USING ERRCODE = 'insufficient_privilege';
    END IF;
    UPDATE public.account_requests
       SET status = CASE WHEN p_approve THEN 'approved' ELSE 'rejected' END,
           decided_by = actor, decided_at = now(), new_password_hash = NULL
     WHERE id = req.id;
    IF p_approve THEN
        UPDATE public.users
           SET is_active            = is_active OR req.kind = 'activate',
               role                 = coalesce(req.new_role, role),
               password_hash        = coalesce(req.new_password_hash, password_hash),
               must_change_password = must_change_password OR req.kind = 'reset_password',
               failed_logins        = CASE WHEN req.kind = 'reset_password' THEN 0 ELSE failed_logins END,
               locked_until         = CASE WHEN req.kind = 'reset_password' THEN NULL ELSE locked_until END,
               token_version        = token_version + 1
         WHERE id = req.target_user_id;
    END IF;
    PERFORM public.log_event(CASE WHEN p_approve THEN 'user.approve_' ELSE 'user.reject_' END || req.kind,
                             'user', req.target_user_id, 'allowed',
                             jsonb_strip_nulls(jsonb_build_object('request_id', req.id, 'new_role', req.new_role)));
    RETURN CASE WHEN p_approve THEN 'approved' ELSE 'rejected' END;
END;
$$;

-- Anyone may change their own password. The app checks the current one first.
CREATE FUNCTION account_change_own_password(p_password_hash text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    actor   integer := public.app_actor();
    version integer;
BEGIN
    IF actor IS NULL THEN
        RAISE EXCEPTION 'no active user for this account' USING ERRCODE = 'insufficient_privilege';
    END IF;
    UPDATE public.users
       SET password_hash = p_password_hash, must_change_password = false, token_version = token_version + 1
     WHERE id = actor RETURNING token_version INTO version;
    PERFORM public.log_event('user.change_own_password', 'user', actor, 'allowed', NULL);
    RETURN version;     -- the app stores it in the session, so this login keeps working
END;
$$;

-- Grants --------------------------------------------------------------------
-- New functions are open to PUBLIC by default, so close them all before granting.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

GRANT EXECUTE ON FUNCTION auth_lookup(text), auth_record_failure(text), auth_record_success(integer),
                          auth_session_valid(integer, integer) TO app_login;

GRANT EXECUTE ON FUNCTION app_actor(), log_event(text, text, integer, text, jsonb),
                          account_change_own_password(text)
    TO app_l1_analyst, app_ir_lead, app_manager, app_admin;

-- INSERT and UPDATE name their columns. Ids, codes and times cannot be written by any app account.

-- l1_analyst: the only account that creates incidents
GRANT SELECT ON incidents, incident_notes, evidence TO app_l1_analyst;
GRANT INSERT (title, description, severity, category, source, affected_asset, occurred_at,
              personal_data_involved, reported_by) ON incidents TO app_l1_analyst;
GRANT UPDATE (status, severity, category, handoff_note, personal_data_involved, resolution_summary)
    ON incidents TO app_l1_analyst;

-- ir_lead
GRANT SELECT ON incidents, incident_notes, evidence TO app_ir_lead;
GRANT UPDATE (status, assigned_to, severity, category, personal_data_involved, resolution_summary,
              deleted_at, delete_reason) ON incidents TO app_ir_lead;

-- both: add notes and evidence, never change them
GRANT INSERT (incident_id, author_id, body) ON incident_notes TO app_l1_analyst, app_ir_lead;
GRANT INSERT (incident_id, filename, description, content, added_by) ON evidence
    TO app_l1_analyst, app_ir_lead;

-- manager: reads cases and the audit log, decides account requests
GRANT SELECT ON incidents, incident_notes, evidence, audit_log TO app_manager;
GRANT EXECUTE ON FUNCTION account_decide(integer, boolean) TO app_manager;

-- admin: accounts and counts only, never incident content or password hashes
GRANT SELECT (id, username, email, display_name, role, is_active, must_change_password, locked_until, created_at)
    ON users TO app_admin;
GRANT SELECT ON system_stats TO app_admin;
GRANT EXECUTE ON FUNCTION account_create(text, text, text, text, text, text),
                          account_set_role(integer, text, text),
                          account_reset_password(integer, text, text),
                          account_activate(integer, text), account_deactivate(integer, text) TO app_admin;

-- requests, without the waiting password hash
GRANT SELECT (id, kind, target_user_id, new_role, reason, status, requested_by, requested_at,
              decided_by, decided_at) ON account_requests TO app_manager, app_admin;

-- Names on the case, audit and approval pages. The manager also sees the current role and state
-- of the account a request is about.
GRANT SELECT (id, display_name) ON users TO app_l1_analyst, app_ir_lead, app_manager;
GRANT SELECT (username, role, is_active) ON users TO app_manager;

-- No account has DELETE on any table, or INSERT, UPDATE or DELETE on audit_log or users.
