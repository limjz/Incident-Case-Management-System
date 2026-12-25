-- Row-level security. Junzhao only.
-- Run by the owner account through scripts/init_db.py, after roles.sql.
-- app/db.py sets app.user_id per transaction. app_actor() (roles.sql) turns it into a user id
-- only when that user is active and belongs to the account in use. Otherwise it is NULL,
-- which matches no row. (SELECT ...) makes PostgreSQL run it once per query, not once per row.

ALTER TABLE incidents      ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents      FORCE  ROW LEVEL SECURITY;
ALTER TABLE incident_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE incident_notes FORCE  ROW LEVEL SECURITY;
ALTER TABLE evidence       ENABLE ROW LEVEL SECURITY;
ALTER TABLE evidence       FORCE  ROW LEVEL SECURITY;

-- incidents ----------------------------------------------------------------
-- L1 sees the L1 pool (nobody picked it up yet) and the cases they picked up themselves.
-- A case is changed only until it is escalated or ended. The trigger allows only pick up from the pool.
CREATE POLICY l1_select ON incidents FOR SELECT TO app_l1_analyst
    USING ((SELECT app_actor()) IS NOT NULL AND deleted_at IS NULL
           AND (picked_up_by IS NULL OR picked_up_by = (SELECT app_actor())));
CREATE POLICY l1_insert ON incidents FOR INSERT TO app_l1_analyst
    WITH CHECK (reported_by = (SELECT app_actor()) AND status = 'new' AND picked_up_by IS NULL
                AND deleted_at IS NULL);
CREATE POLICY l1_update ON incidents FOR UPDATE TO app_l1_analyst
    USING ((SELECT app_actor()) IS NOT NULL AND deleted_at IS NULL AND status IN ('new', 'triaged')
           AND (picked_up_by IS NULL OR picked_up_by = (SELECT app_actor())))
    WITH CHECK (deleted_at IS NULL AND (picked_up_by IS NULL OR picked_up_by = (SELECT app_actor())));

-- IR lead sees everything, soft-deleted rows included. The trigger limits what each step changes.
CREATE POLICY ir_select ON incidents FOR SELECT TO app_ir_lead
    USING ((SELECT app_actor()) IS NOT NULL);
CREATE POLICY ir_update ON incidents FOR UPDATE TO app_ir_lead
    USING ((SELECT app_actor()) IS NOT NULL AND deleted_at IS NULL) WITH CHECK (true);

-- Manager reads everything except soft-deleted rows. The audit log shows who deleted what and why.
CREATE POLICY manager_select ON incidents FOR SELECT TO app_manager
    USING ((SELECT app_actor()) IS NOT NULL AND deleted_at IS NULL);

-- Admin: no policy and no grant, so no rows.

-- FORCE applies these rules to the table owner too. This lets the owner (seed.py, the
-- system_stats view) work without being a superuser, as on the VM. The web app never uses it.
CREATE POLICY owner_all ON incidents FOR ALL TO CURRENT_USER USING (true) WITH CHECK (true);

-- incident_notes and evidence follow the parent incident --------------------
-- The subquery runs under the caller's own incidents policies, so a child row is visible
-- only if the same person could see its incident.
CREATE POLICY notes_select ON incident_notes FOR SELECT TO app_l1_analyst, app_ir_lead, app_manager
    USING (EXISTS (SELECT 1 FROM incidents i WHERE i.id = incident_notes.incident_id));
CREATE POLICY notes_insert_l1 ON incident_notes FOR INSERT TO app_l1_analyst
    WITH CHECK (author_id = (SELECT app_actor())
                AND EXISTS (SELECT 1 FROM incidents i WHERE i.id = incident_notes.incident_id
                                AND i.picked_up_by = (SELECT app_actor()) AND i.status IN ('new', 'triaged')));
CREATE POLICY notes_insert_ir ON incident_notes FOR INSERT TO app_ir_lead
    WITH CHECK (author_id = (SELECT app_actor())
                AND EXISTS (SELECT 1 FROM incidents i WHERE i.id = incident_notes.incident_id
                                AND i.deleted_at IS NULL));
CREATE POLICY owner_all ON incident_notes FOR ALL TO CURRENT_USER USING (true) WITH CHECK (true);

CREATE POLICY evidence_select ON evidence FOR SELECT TO app_l1_analyst, app_ir_lead, app_manager
    USING (EXISTS (SELECT 1 FROM incidents i WHERE i.id = evidence.incident_id));
CREATE POLICY evidence_insert_l1 ON evidence FOR INSERT TO app_l1_analyst
    WITH CHECK (added_by = (SELECT app_actor())
                AND EXISTS (SELECT 1 FROM incidents i WHERE i.id = evidence.incident_id
                                AND i.picked_up_by = (SELECT app_actor()) AND i.status IN ('new', 'triaged')));
CREATE POLICY evidence_insert_ir ON evidence FOR INSERT TO app_ir_lead
    WITH CHECK (added_by = (SELECT app_actor())
                AND EXISTS (SELECT 1 FROM incidents i WHERE i.id = evidence.incident_id
                                AND i.deleted_at IS NULL AND i.status IN ('escalated', 'investigating')));
CREATE POLICY owner_all ON evidence FOR ALL TO CURRENT_USER USING (true) WITH CHECK (true);
