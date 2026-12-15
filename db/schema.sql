-- Schema for the Incident Case Management System. Junzhao only.
-- Run by the owner account through scripts/init_db.py. First draft, hardened later.

CREATE TABLE users (
    id            serial PRIMARY KEY,
    username      varchar(64)  NOT NULL UNIQUE,
    email         varchar(254) UNIQUE,                  -- synthetic, example.com only
    password_hash varchar(255) NOT NULL,
    display_name  varchar(100) NOT NULL,
    role          varchar(20)  NOT NULL
                  CHECK (role IN ('l1_analyst', 'ir_lead', 'manager', 'admin')),
    is_active     boolean      NOT NULL DEFAULT true,
    created_at    timestamptz  NOT NULL DEFAULT now(),
    CHECK (username ~ '^[a-z0-9._-]{3,64}$')
);

CREATE TABLE incidents (
    id           serial PRIMARY KEY,
    title        varchar(200)  NOT NULL CHECK (length(btrim(title)) > 0),
    description  varchar(5000) NOT NULL,
    severity     varchar(10)   NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    category     varchar(50),
    status       varchar(20)   NOT NULL DEFAULT 'new'
                 CHECK (status IN ('new', 'triaged', 'escalated', 'investigating',
                                   'resolved', 'closed', 'false_positive')),
    reporter_id  integer       NOT NULL REFERENCES users(id),
    owner_id     integer       REFERENCES users(id),
    handoff_note varchar(2000),
    created_at   timestamptz   NOT NULL DEFAULT now(),
    updated_at   timestamptz   NOT NULL DEFAULT now(),
    deleted_at   timestamptz                            -- soft delete, never erase
);
CREATE INDEX incidents_status_idx   ON incidents (status);
CREATE INDEX incidents_reporter_idx ON incidents (reporter_id);

CREATE TABLE incident_notes (
    id          serial PRIMARY KEY,
    incident_id integer       NOT NULL REFERENCES incidents(id),
    author_id   integer       NOT NULL REFERENCES users(id),
    body        varchar(5000) NOT NULL CHECK (length(btrim(body)) > 0),
    created_at  timestamptz   NOT NULL DEFAULT now()
);
CREATE INDEX incident_notes_incident_idx ON incident_notes (incident_id);

-- Metadata and a hash only. No file storage.
CREATE TABLE evidence (
    id          serial PRIMARY KEY,
    incident_id integer      NOT NULL REFERENCES incidents(id),
    filename    varchar(255) NOT NULL,
    sha256      char(64)     NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size_bytes  bigint       NOT NULL CHECK (size_bytes >= 0),
    added_by    integer      NOT NULL REFERENCES users(id),
    added_at    timestamptz  NOT NULL DEFAULT now()
);
CREATE INDEX evidence_incident_idx ON evidence (incident_id);

-- Append-only. Nobody gets UPDATE or DELETE (see roles.sql).
CREATE TABLE audit_log (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    actor_id    integer     REFERENCES users(id),
    actor_role  varchar(20),
    action      varchar(64) NOT NULL,
    target_type varchar(32),
    target_id   integer,
    outcome     varchar(10) NOT NULL CHECK (outcome IN ('allowed', 'denied')),
    detail      jsonb
);
CREATE INDEX audit_log_at_idx ON audit_log (at);
-- SECURITY-TODO(junzhao): consider a trigger that rejects UPDATE/DELETE on audit_log even for the owner,
-- and hash-chaining rows for tamper evidence.

-- Second line of defence for the lifecycle in app/services/workflow.py.
CREATE FUNCTION incidents_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    unchanged incidents%ROWTYPE;
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status AND (OLD.status, NEW.status) NOT IN (
        ('new', 'triaged'),
        ('new', 'escalated'), ('triaged', 'escalated'),
        ('new', 'false_positive'), ('triaged', 'false_positive'), ('escalated', 'false_positive'),
        ('escalated', 'investigating'),
        ('investigating', 'resolved'),
        ('resolved', 'closed'),
        ('closed', 'investigating'), ('false_positive', 'investigating')
    ) THEN
        RAISE EXCEPTION 'status change % -> % is not allowed', OLD.status, NEW.status
            USING ERRCODE = 'check_violation';
    END IF;

    -- Closed and false_positive rows are frozen: only a reopen or the soft delete.
    IF OLD.status IN ('closed', 'false_positive') AND NEW.status = OLD.status THEN
        unchanged := NEW;
        unchanged.deleted_at := OLD.deleted_at;
        unchanged.updated_at := OLD.updated_at;
        IF unchanged IS DISTINCT FROM OLD
           OR NOT (OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL) THEN
            RAISE EXCEPTION 'incident % is read-only while %', OLD.id, OLD.status
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    -- SECURITY-TODO(junzhao): reject changes to reporter_id/created_at and un-deleting
    -- (deleted_at back to NULL); consider column-level UPDATE grants instead.

    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE TRIGGER incidents_guard
    BEFORE UPDATE ON incidents
    FOR EACH ROW EXECUTE FUNCTION incidents_guard();

-- Counts only, never incident content. Admin reads this instead of incidents.
CREATE VIEW system_stats AS
    SELECT 'incidents_by_status'::text AS metric, status::text AS label, count(*)::bigint AS total
      FROM incidents WHERE deleted_at IS NULL GROUP BY status
    UNION ALL
    SELECT 'users_by_role', role::text, count(*) FROM users GROUP BY role
    UNION ALL
    SELECT 'audit_rows', 'all', count(*) FROM audit_log;
