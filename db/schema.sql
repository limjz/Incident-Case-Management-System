-- Schema for the Incident Case Management System. Junzhao only.
-- Run by the owner account through scripts/init_db.py, before roles.sql and rls.sql.

CREATE TABLE users (
    id                   integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username             varchar(64)  NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9._-]{3,64}$'),
    email                varchar(254) UNIQUE,           -- synthetic, example.com only
    password_hash        varchar(255) NOT NULL,
    display_name         varchar(100) NOT NULL CHECK (length(btrim(display_name)) > 0),
    role                 varchar(20)  NOT NULL
                         CHECK (role IN ('l1_analyst', 'ir_lead', 'manager', 'admin')),
    is_active            boolean      NOT NULL DEFAULT true,
    must_change_password boolean      NOT NULL DEFAULT false,   -- admin chose the current password
    failed_logins        integer      NOT NULL DEFAULT 0 CHECK (failed_logins >= 0),
    locked_until         timestamptz,
    created_at           timestamptz  NOT NULL DEFAULT now()
);

CREATE TABLE incidents (
    id                     integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_code          varchar(20)   NOT NULL UNIQUE,   -- INC-2026-0001, set by trigger
    title                  varchar(200)  NOT NULL CHECK (length(btrim(title)) > 0),
    description            varchar(5000) NOT NULL CHECK (length(btrim(description)) > 0),
    severity               varchar(10)   NOT NULL
                           CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    category               varchar(50),
    personal_data_involved boolean       NOT NULL DEFAULT false,   -- possible PDPA breach
    status                 varchar(20)   NOT NULL DEFAULT 'new'
                           CHECK (status IN ('new', 'triaged', 'escalated', 'investigating',
                                             'resolved', 'closed', 'false_positive')),
    reported_by            integer       NOT NULL REFERENCES users(id),   -- who logged it, not who works on it
    picked_up_by           integer       REFERENCES users(id),            -- the L1 analyst. NULL: in the L1 pool
    assigned_to            integer       REFERENCES users(id),            -- the IR lead. NULL while escalated: in the IR pool
    handoff_note           varchar(2000),
    resolution_summary     varchar(5000),
    resolved_by            integer       REFERENCES users(id),
    -- The database sets every time below. The time of every other step is in audit_log.
    reported_at            timestamptz   NOT NULL DEFAULT now(),
    escalated_at           timestamptz,
    ir_returned_at         timestamptz,        -- last return to the IR pool. Hides earlier leads' notes (rls.sql)
    resolved_at            timestamptz,
    updated_at             timestamptz   NOT NULL DEFAULT now(),
    deleted_at             timestamptz,        -- soft delete, never erase. Who and why: audit_log

    CONSTRAINT handed_on_case_was_picked_up CHECK (status IN ('new', 'triaged') OR picked_up_by IS NOT NULL),
    CONSTRAINT escalated_is_complete CHECK (status <> 'escalated' OR
        (escalated_at IS NOT NULL AND category IS NOT NULL AND handoff_note IS NOT NULL)),
    CONSTRAINT worked_case_has_owner CHECK (status NOT IN ('investigating', 'resolved', 'closed')
        OR assigned_to IS NOT NULL),
    CONSTRAINT finished_case_is_resolved CHECK (
        (status IN ('resolved', 'closed', 'false_positive')) = (resolved_at IS NOT NULL)
        AND num_nonnulls(resolved_at, resolved_by, resolution_summary) IN (0, 3))
);
CREATE INDEX incidents_status_idx   ON incidents (status);
CREATE INDEX incidents_analyst_idx  ON incidents (picked_up_by);
CREATE INDEX incidents_assignee_idx ON incidents (assigned_to);

CREATE TABLE incident_notes (
    id          integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id integer       NOT NULL REFERENCES incidents(id),
    author_id   integer       NOT NULL REFERENCES users(id),
    body        varchar(5000) NOT NULL CHECK (length(btrim(body)) > 0),
    created_at  timestamptz   NOT NULL DEFAULT now()
);
CREATE INDEX incident_notes_incident_idx ON incident_notes (incident_id);

-- The file lives in the row, so row-level security protects it like everything else.
-- The database computes the hash and the size, so neither can be faked.
CREATE TABLE evidence (
    id          integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id integer       NOT NULL REFERENCES incidents(id),
    filename    varchar(255)  NOT NULL CHECK (filename !~ '[/\\[:cntrl:]]' AND length(btrim(filename)) > 0),
    description varchar(1000) NOT NULL CHECK (length(btrim(description)) > 0),
    content     bytea         NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 5242880),   -- 5 MB
    sha256      char(64)      GENERATED ALWAYS AS (encode(sha256(content), 'hex')) STORED,
    size_bytes  integer       GENERATED ALWAYS AS (octet_length(content)) STORED,
    added_by    integer       NOT NULL REFERENCES users(id),
    added_at    timestamptz   NOT NULL DEFAULT now()
);
CREATE INDEX evidence_incident_idx ON evidence (incident_id);

-- Account changes that need a manager's approval (four-eyes rule).
CREATE TABLE account_requests (
    id                integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind              varchar(20)   NOT NULL CHECK (kind IN ('activate', 'change_role')),
    target_user_id    integer       NOT NULL REFERENCES users(id),
    new_role          varchar(20)   CHECK (new_role IN ('l1_analyst', 'ir_lead', 'manager', 'admin')),
    reason            varchar(1000) NOT NULL CHECK (length(btrim(reason)) > 0),
    status            varchar(10)   NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending', 'approved', 'rejected')),
    requested_by      integer       NOT NULL REFERENCES users(id),
    requested_at      timestamptz   NOT NULL DEFAULT now(),
    decided_by        integer       REFERENCES users(id),
    decided_at        timestamptz,
    CHECK ((kind = 'change_role') = (new_role IS NOT NULL)),
    CHECK ((status = 'pending') = (decided_at IS NULL) AND (decided_at IS NULL) = (decided_by IS NULL)),
    CHECK (requested_by <> target_user_id AND decided_by <> requested_by AND decided_by <> target_user_id)
);
CREATE UNIQUE INDEX account_requests_one_pending ON account_requests (target_user_id)
    WHERE status = 'pending';

-- Append-only. Accounts write through log_event() in roles.sql and nobody can change a row.
CREATE TABLE audit_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    actor_id    integer     REFERENCES users(id),        -- NULL: failed login, unknown username
    actor_role  varchar(20),
    action      varchar(64) NOT NULL,
    target_type varchar(32),
    target_id   integer,
    outcome     varchar(10) NOT NULL CHECK (outcome IN ('allowed', 'denied')),
    detail      jsonb
);
CREATE INDEX audit_log_at_idx ON audit_log (at);

-- Stops UPDATE, DELETE and TRUNCATE for every account, the owner included.
-- The owner could still drop this trigger, so copies of the log belong off the server.
CREATE FUNCTION audit_log_frozen() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only' USING ERRCODE = 'insufficient_privilege';
END;
$$;
CREATE TRIGGER audit_log_frozen BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_frozen();

CREATE FUNCTION incidents_set_code() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.incident_code := format('INC-%s-%s',
        to_char(NEW.reported_at AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY'),
        lpad(NEW.id::text, greatest(4, length(NEW.id::text)), '0'));
    RETURN NEW;
END;
$$;
CREATE TRIGGER incidents_set_code BEFORE INSERT ON incidents
    FOR EACH ROW EXECUTE FUNCTION incidents_set_code();

-- Second line of defence for the lifecycle in app/services/workflow.py.
-- Each step copies the columns it may change from NEW onto OLD, and stamps who and when itself.
-- Any other difference between the result and NEW is refused.
CREATE FUNCTION incidents_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    is_l1  boolean := current_user = 'app_l1_analyst';
    is_ir  boolean := current_user = 'app_ir_lead';
    actor  integer := public.app_actor();
    step   text    := OLD.status || '>' || NEW.status;
    result incidents%ROWTYPE := OLD;
    asked  incidents%ROWTYPE := NEW;
    reason text;
BEGIN
    IF actor IS NULL OR NOT (is_l1 OR is_ir) THEN
        RAISE EXCEPTION 'incidents change only through an analyst or IR lead'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF OLD.deleted_at IS NOT NULL THEN
        RAISE EXCEPTION 'incident % is deleted', OLD.id USING ERRCODE = 'check_violation';
    END IF;

    result.status := NEW.status;

    IF is_ir AND NEW.deleted_at IS NOT NULL AND NEW.status = OLD.status THEN     -- soft delete
        reason := NULLIF(btrim(current_setting('app.delete_reason', true)), '');
        IF reason IS NULL OR length(reason) > 1000 THEN
            RAISE EXCEPTION 'a delete needs a reason, use incident_delete()' USING ERRCODE = 'check_violation';
        END IF;
        result.deleted_at := now();
        -- Written here, not by the app, so a delete can never go unrecorded.
        PERFORM public.log_event('incident.soft_delete', 'incident', OLD.id, 'allowed',
            jsonb_build_object('incident_code', OLD.incident_code, 'reason', reason));

    ELSIF is_l1 AND step IN ('new>new', 'triaged>triaged')
          AND OLD.picked_up_by IS NULL AND NEW.picked_up_by = actor THEN              -- pick up
        result.picked_up_by := actor;

    -- Return to the L1 pool: back to new with nobody on it, as when it was reported.
    -- Notes and evidence stay, but row-level security shows them only to their author.
    ELSIF is_l1 AND step IN ('new>new', 'triaged>new')
          AND OLD.picked_up_by = actor AND NEW.picked_up_by IS NULL THEN
        result.picked_up_by := NULL;

    ELSIF is_l1 AND OLD.picked_up_by IS DISTINCT FROM actor THEN
        RAISE EXCEPTION 'incident %: pick it up first', OLD.id USING ERRCODE = 'check_violation';

    ELSIF is_l1 AND step = 'new>triaged' THEN
        NULL;                                                                    -- status only

    ELSIF is_l1 AND step IN ('new>escalated', 'triaged>escalated') THEN
        result.severity               := NEW.severity;
        result.category               := NULLIF(btrim(NEW.category), '');
        result.handoff_note           := NULLIF(btrim(NEW.handoff_note), '');
        result.personal_data_involved := NEW.personal_data_involved;
        result.escalated_at           := now();
        IF NEW.severity IN ('high', 'critical')
           AND NOT EXISTS (SELECT 1 FROM public.evidence e WHERE e.incident_id = OLD.id) THEN
            RAISE EXCEPTION 'a high or critical incident needs evidence before escalation'
                USING ERRCODE = 'check_violation';
        END IF;

    ELSIF (is_l1 AND step IN ('new>false_positive', 'triaged>false_positive')
                 AND OLD.severity IN ('low', 'medium'))
       OR (is_ir AND step = 'escalated>false_positive')
       OR (is_ir AND step = 'investigating>false_positive' AND OLD.assigned_to = actor) THEN
        result.resolution_summary := NULLIF(btrim(NEW.resolution_summary), '');
        result.resolved_by        := actor;
        result.resolved_at        := now();
        IF step = 'escalated>false_positive' THEN
            result.assigned_to := actor;
        END IF;

    ELSIF is_ir AND step = 'escalated>investigating' THEN                        -- take
        result.assigned_to := actor;

    -- Return to the IR pool: back to escalated with no owner. The next lead sees the L1
    -- handoff, not the earlier leads' notes and evidence (rls.sql uses ir_returned_at).
    ELSIF is_ir AND step = 'investigating>escalated' AND OLD.assigned_to = actor
          AND NEW.assigned_to IS NULL THEN
        result.assigned_to    := NULL;
        result.ir_returned_at := now();

    ELSIF is_ir AND step IN ('investigating>investigating', 'resolved>resolved')
          AND OLD.assigned_to <> actor AND NEW.assigned_to = actor THEN          -- take over
        result.assigned_to := actor;

    ELSIF is_ir AND step = 'investigating>investigating' AND OLD.assigned_to = actor THEN
        result.severity               := NEW.severity;                           -- reassess
        result.category               := NEW.category;
        result.personal_data_involved := NEW.personal_data_involved;

    ELSIF is_ir AND step = 'investigating>resolved' AND OLD.assigned_to = actor THEN
        result.resolution_summary := NULLIF(btrim(NEW.resolution_summary), '');
        result.resolved_by        := actor;
        result.resolved_at        := now();

    ELSIF is_ir AND step = 'resolved>closed' AND OLD.assigned_to = actor THEN
        NULL;                                                                    -- status only

    ELSIF is_ir AND step IN ('closed>investigating', 'false_positive>investigating') THEN   -- reopen
        result.assigned_to        := actor;
        result.resolution_summary := NULL;      -- the earlier outcome stays in notes and audit_log
        result.resolved_by        := NULL;
        result.resolved_at        := NULL;

    ELSE
        RAISE EXCEPTION 'incident %: % is not allowed here', OLD.id, step
            USING ERRCODE = 'check_violation';
    END IF;

    -- Columns the database stamps are ignored in the request. Anything else must match.
    asked.updated_at         := result.updated_at;
    asked.escalated_at       := result.escalated_at;
    asked.ir_returned_at     := result.ir_returned_at;
    asked.assigned_to        := CASE WHEN NEW.assigned_to IS DISTINCT FROM OLD.assigned_to
                                          AND NEW.assigned_to IS DISTINCT FROM actor
                                     THEN NEW.assigned_to ELSE result.assigned_to END;
    asked.resolved_at        := result.resolved_at;
    asked.resolved_by        := result.resolved_by;
    asked.deleted_at         := result.deleted_at;
    asked.category           := NULLIF(btrim(NEW.category), '');
    asked.handoff_note       := NULLIF(btrim(NEW.handoff_note), '');
    asked.resolution_summary := CASE WHEN step LIKE '%>investigating' AND OLD.status <> 'investigating'
                                     THEN NULL ELSE NULLIF(btrim(NEW.resolution_summary), '') END;
    result.category          := NULLIF(btrim(result.category), '');
    IF asked IS DISTINCT FROM result THEN
        RAISE EXCEPTION 'incident %: this step may not change those columns', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;

    result.updated_at := now();
    RETURN result;
END;
$$;
CREATE TRIGGER incidents_guard BEFORE UPDATE ON incidents
    FOR EACH ROW EXECUTE FUNCTION incidents_guard();

-- Soft delete with its reason. Runs with the caller's own rights, so the grants, the row rules
-- and the trigger above still decide. Returns false if the case is missing or already deleted.
CREATE FUNCTION incident_delete(p_incident_id integer, p_reason text) RETURNS boolean
LANGUAGE plpgsql AS $$
DECLARE
    done boolean;
BEGIN
    PERFORM set_config('app.delete_reason', coalesce(p_reason, ''), true);
    UPDATE public.incidents SET deleted_at = now() WHERE id = p_incident_id;
    done := FOUND;
    PERFORM set_config('app.delete_reason', '', true);
    RETURN done;
END;
$$;

-- Counts only, never incident content. Admin reads this instead of incidents.
CREATE VIEW system_stats AS
    SELECT 'incidents_by_status'::text AS metric, status::text AS label, count(*)::bigint AS total
      FROM incidents WHERE deleted_at IS NULL GROUP BY status
    UNION ALL
    SELECT 'users_by_role', role::text, count(*) FROM users GROUP BY role
    UNION ALL
    SELECT 'audit_rows', 'all', count(*) FROM audit_log;
