# Page data handshake

What each route gives its template. The designer builds against this; the backend teammate keeps it true.
Change a row here in the same pull request as the route or template change.

Every page also gets `user` = `{name, role}` (or `None` when logged out) and `nav` = list of `{label, url}`, already filtered by role.
Until a new user replaces their first password, every page sends them to `/password`.
Every form must include `{{ csrf_input() }}`. Dates are Python `datetime` values: format them with `.strftime(...)`.

| URL | Method | Allowed roles | Template | Data given to the template |
| --- | --- | --- | --- | --- |
| `/login` | GET | anyone (logged-in users are sent to `/dashboard`) | `login.html` | `error` = `None` |
| `/login` | POST | anyone | `login.html` on failure (401), else 303 to `/dashboard` | `error` = generic message |
| `/logout` | POST | all roles | none, 303 to `/login` | none |
| `/` | GET | all roles | none, 303 to `/dashboard` | none |
| `/dashboard` | GET | all roles | `dashboard.html` | l1_analyst, ir_lead, manager: `counts` = list of `{status, total}`, `stats` = `None`. admin: `stats` = list of `{metric, label, total}`, `counts` = `None` |
| `/incidents` | GET | l1_analyst (the L1 pool and own cases), ir_lead, manager (not soft-deleted) | `incidents_list.html` | query `?view=all`, `pool` or `mine`. `view` = the open tab; `views` = list of tabs to show; `incidents` = list of `{id, incident_code, title, status, severity, reported_at, analyst_name, owner_name, is_deleted}` (latest 200). No `analyst_name` means it is in the L1 pool |
| `/incidents/new` | GET | l1_analyst | `incident_new.html` | `severities` = list of str |
| `/incidents/new` | POST | l1_analyst | 303 to `/incidents/{id}` | form: `title`, `description`, `severity`, `category` (optional), `personal_data_involved` (checkbox) |
| `/incidents/{id}` | GET | l1_analyst (the L1 pool and own cases), ir_lead, manager (not soft-deleted) | `incident_detail.html` | `incident` = `{id, incident_code, title, description, severity, category, personal_data_involved, status, handoff_note, resolution_summary, reported_at, escalated_at, resolved_at, updated_at, is_deleted, reporter_name, analyst_name, owner_name, resolver_name}`; `notes` = list of `{body, created_at, author_name}`; `evidence` = list of `{id, filename, description, sha256, size_bytes, added_at, added_by_name}`; `actions` = list of action names this user can take now; `severities` = list of str |
| `/incidents/{id}/evidence` | POST | l1_analyst (own cases, new/triaged), ir_lead (escalated/investigating) | 303 to detail | multipart form: `file` (up to 5 MB), `description` |
| `/incidents/{id}/evidence/{evidence_id}` | GET | same as the case page | none, file download | always a download, and written to the audit log |
| `/incidents/{id}/pick-up` | POST | l1_analyst (the case is in the L1 pool) | 303 to detail | form: none |
| `/incidents/{id}/return` | POST | l1_analyst (own cases, new/triaged) | 303 to detail | form: `reason` |
| `/incidents/{id}/triage` | POST | l1_analyst (own cases) | 303 to detail | form: `note` |
| `/incidents/{id}/escalate` | POST | l1_analyst (own cases, high/critical need evidence first) | 303 to detail | form: `severity`, `category`, `handoff_note`, `personal_data_involved` (checkbox) |
| `/incidents/{id}/false-positive` | POST | l1_analyst (own cases, Low/Medium, new/triaged), ir_lead (escalated, or investigating if they own it) | 303 to detail | form: `note` |
| `/incidents/{id}/take` | POST | ir_lead | 303 to detail | form: none |
| `/incidents/{id}/take-over` | POST | ir_lead (not the owner) | 303 to detail | form: `reason` |
| `/incidents/{id}/resolve` | POST | ir_lead (owner only) | 303 to detail | form: `note` |
| `/incidents/{id}/close` | POST | ir_lead (owner only) | 303 to detail | form: none |
| `/incidents/{id}/reopen` | POST | ir_lead | 303 to detail | form: `reason` |
| `/incidents/{id}/delete` | POST | ir_lead | 303 to `/incidents` | form: `reason` (soft delete) |
| `/audit` | GET | manager | `audit.html` | `rows` = list of `{at, actor_role, actor_name, action, target_type, target_id, outcome, detail}` (latest 200, `detail` is JSON text) |
| `/users` | GET | admin | `users.html` | `my_id` = int; `roles` = list of str; `users` = list of `{id, username, email, display_name, role, is_active, is_locked, created_at, pending_kind, pending_role}` (never `password_hash`) |
| `/users` | POST | admin | 303 to `/users` | form: `username`, `email`, `display_name`, `role`, `password` (12 or more characters), `reason` |
| `/users/{id}/role` | POST | admin, never their own | 303 to `/users` | form: `role`, `reason`. Always waits for a manager |
| `/users/{id}/activate`, `/users/{id}/deactivate` | POST | admin, never their own | 303 to `/users` | form: `reason` |
| `/approvals` | GET | manager | `approvals.html` | `requests` = list of `{id, kind, new_role, reason, status, requested_at, decided_at, target_username, target_name, target_role, requested_by_name, decided_by_name, can_decide}` (latest 100, pending first) |
| `/approvals/{id}` | POST | manager, never about themselves | 303 to `/approvals` | form: `decision` = `approve` or `reject` |
| `/password` | GET | all roles | `password.html` | `error` = `None`; `first_login` = bool |
| `/password` | POST | all roles | `password.html` on failure (400), else 303 to `/dashboard` | form: `current_password`, `new_password`, `confirm_password` |
| any error | any | any | `error.html` | `status` = int, `message` = generic text safe to show |

"Own cases" for an L1 analyst means the cases they picked up, not the ones they reported.

Action names in `actions` and the form each one posts to:
`pick_up` → `/pick-up`, `return_to_pool` → `/return`, `triage` → `/triage`, `escalate` → `/escalate`, `false_positive` → `/false-positive`, `take` → `/take`,
`take_over` → `/take-over`, `add_evidence` → `/evidence`,
`resolve` → `/resolve`, `close` → `/close`, `reopen` → `/reopen`, `soft_delete` → `/delete`.
