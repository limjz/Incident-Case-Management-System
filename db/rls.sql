-- Row-level security. Junzhao only.
-- Run by the owner account through scripts/init_db.py, after roles.sql.
-- app/db.py sets app.user_id per transaction with set_config(..., true).
-- An unset app.user_id becomes NULL, which matches no L1 row.

ALTER TABLE incidents      ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents      FORCE  ROW LEVEL SECURITY;
ALTER TABLE incident_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_notes FORCE  ROW LEVEL SECURITY;
ALTER TABLE evidence       ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence       FORCE  ROW LEVEL SECURITY;

-- incidents ----------------------------------------------------------------
-- L1 sees and changes only what they reported (team decision pending: own cases only).
CREATE POLICY l1_select ON incidents FOR SELECT TO app_l1_analyst
    USING (reporter_id = NULLIF(current_setting('app.user_id', true), '')::int
           AND deleted_at IS NULL);
CREATE POLICY l1_insert ON incidents FOR INSERT TO app_l1_analyst
    WITH CHECK (reporter_id = NULLIF(current_setting('app.user_id', true), '')::int
                AND status = 'new' AND deleted_at IS NULL);
-- After escalation the case is read-only for L1, so only new/triaged rows are updatable.
CREATE POLICY l1_update ON incidents FOR UPDATE TO app_l1_analyst
    USING (reporter_id = NULLIF(current_setting('app.user_id', true), '')::int
           AND deleted_at IS NULL AND status IN ('new', 'triaged'))
    WITH CHECK (reporter_id = NULLIF(current_setting('app.user_id', true), '')::int
                AND deleted_at IS NULL);

-- IR lead sees everything, soft-deleted rows included. Has no DELETE grant.
CREATE POLICY ir_all ON incidents FOR ALL TO app_ir_lead
    USING (true) WITH CHECK (true);

-- Manager reads everything except soft-deleted rows.
CREATE POLICY manager_select ON incidents FOR SELECT TO app_manager
    USING (deleted_at IS NULL);

-- Admin: no policy, so no rows (and no grant either).

-- SECURITY-TODO(junzhao): approved deviation #4. FORCE applies RLS to the table owner too.
-- This lets the owner account (seed.py, the system_stats view) work when it is not a superuser,
-- as on the VM. CURRENT_USER is the account running this file. The web app never uses it.
CREATE POLICY owner_all ON incidents FOR ALL TO CURRENT_USER USING (true) WITH CHECK (true);

-- incident_notes and evidence follow the parent incident --------------------
-- The EXISTS subquery runs under the caller's own incidents policies, so a child row
-- is visible only if the same role could see its incident.
CREATE POLICY notes_select ON incident_notes FOR SELECT
    TO app_l1_analyst, app_ir_lead, app_manager
    USING (EXISTS (SELECT 1 FROM incidents i WHERE i.id = incident_notes.incident_id));
CREATE POLICY notes_insert ON incident_notes FOR INSERT
    TO app_l1_analyst, app_ir_lead
    WITH CHECK (author_id = NULLIF(current_setting('app.user_id', true), '')::int
                AND EXISTS (SELECT 1 FROM incidents i WHERE i.id = incident_notes.incident_id));
CREATE POLICY notes_update ON incident_notes FOR UPDATE TO app_ir_lead
    USING (EXISTS (SELECT 1 FROM incidents i WHERE i.id = incident_notes.incident_id));
CREATE POLICY owner_all ON incident_notes FOR ALL TO CURRENT_USER USING (true) WITH CHECK (true);

CREATE POLICY evidence_select ON evidence FOR SELECT
    TO app_ir_lead, app_manager
    USING (EXISTS (SELECT 1 FROM incidents i WHERE i.id = evidence.incident_id));
CREATE POLICY evidence_insert ON evidence FOR INSERT TO app_ir_lead
    WITH CHECK (added_by = NULLIF(current_setting('app.user_id', true), '')::int
                AND EXISTS (SELECT 1 FROM incidents i WHERE i.id = evidence.incident_id));
CREATE POLICY evidence_update ON evidence FOR UPDATE TO app_ir_lead
    USING (EXISTS (SELECT 1 FROM incidents i WHERE i.id = evidence.incident_id));
CREATE POLICY owner_all ON evidence FOR ALL TO CURRENT_USER USING (true) WITH CHECK (true);
