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

-- Manager reads everything, soft-deleted rows included, so a delete cannot hide a case
-- from oversight. The trigger refuses any change to a deleted row. The audit log shows who and why.
CREATE POLICY manager_select ON incidents FOR SELECT TO app_manager
    USING ((SELECT app_actor()) IS NOT NULL);

-- Admin: no policy and no grant, so no rows.

-- FORCE applies these rules to the table owner too. This lets the owner (seed.py, the
-- system_stats view) work without being a superuser, as on the VM. The web app never uses it.
CREATE POLICY owner_all ON incidents FOR ALL TO CURRENT_USER USING (true) WITH CHECK (true);

-- incident_notes and evidence: who sees which rows ---------------------------
-- The subqueries run under the caller's own incidents policies, so a child row is visible
-- only if the same person could see its incident. On top of that, a case handed back to a
-- pool looks fresh to the next person (need to know):
--   L1 sees only the notes and evidence they wrote themselves. Only the analyst who picked a
--     case up can write to it, so an analyst who picks it up again finds their own work.
--   An IR lead sees everything written before escalation (the L1 work they need), their own
--     rows, and rows written after the last return to the IR pool (ir_returned_at).
--     Take over keeps the history, because it is not a return.
--   The manager sees every row. Nothing is ever deleted: the audit log records each return.
CREATE POLICY notes_select_l1 ON incident_notes FOR SELECT TO app_l1_analyst
    USING (author_id = (SELECT app_actor())
           AND EXISTS (SELECT 1 FROM incidents i WHERE i.id = incident_notes.incident_id));
CREATE POLICY notes_select_ir ON incident_notes FOR SELECT TO app_ir_lead
    USING (EXISTS (SELECT 1 FROM incidents i WHERE i.id = incident_notes.incident_id
                      AND (incident_notes.author_id = (SELECT app_actor())
                           OR i.ir_returned_at IS NULL
                           OR incident_notes.created_at < i.escalated_at
                           OR incident_notes.created_at > i.ir_returned_at)));
CREATE POLICY notes_select_manager ON incident_notes FOR SELECT TO app_manager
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

CREATE POLICY evidence_select_l1 ON evidence FOR SELECT TO app_l1_analyst
    USING (added_by = (SELECT app_actor())
           AND EXISTS (SELECT 1 FROM incidents i WHERE i.id = evidence.incident_id));
CREATE POLICY evidence_select_ir ON evidence FOR SELECT TO app_ir_lead
    USING (EXISTS (SELECT 1 FROM incidents i WHERE i.id = evidence.incident_id
                      AND (evidence.added_by = (SELECT app_actor())
                           OR i.ir_returned_at IS NULL
                           OR evidence.added_at < i.escalated_at
                           OR evidence.added_at > i.ir_returned_at)));
CREATE POLICY evidence_select_manager ON evidence FOR SELECT TO app_manager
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
