# Page data handshake

What each route gives its template. The designer builds against this; the backend teammate keeps it true.
Change a row here in the same pull request as the route or template change.

Every page also gets `user` = `{name, role}` (or `None` when logged out) and `nav` = list of `{label, url}`, already filtered by role.
Every form must include `{{ csrf_input() }}`. Dates are Python `datetime` values: format them with `.strftime(...)`.

| URL | Method | Allowed roles | Template | Data given to the template |
| --- | --- | --- | --- | --- |
| `/login` | GET | anyone (logged-in users are sent to `/dashboard`) | `login.html` | `error` = `None` |
| `/login` | POST | anyone | `login.html` on failure (401), else 303 to `/dashboard` | `error` = generic message |
| `/logout` | POST | all roles | none, 303 to `/login` | none |
| `/` | GET | all roles | none, 303 to `/dashboard` | none |
| `/dashboard` | GET | all roles | `dashboard.html` | l1_analyst, ir_lead, manager: `counts` = list of `{status, total}`, `stats` = `None`. admin: `stats` = list of `{metric, label, total}`, `counts` = `None` |
| `/incidents` | GET | l1_analyst (own cases), ir_lead, manager | `incidents_list.html` | `incidents` = list of `{id, title, status, severity, created_at, owner_name, is_deleted}` (latest 200) |
| `/incidents/new` | GET | l1_analyst, ir_lead | `incident_new.html` | `severities` = list of str |
| `/incidents/new` | POST | l1_analyst, ir_lead | 303 to `/incidents/{id}` | form: `title`, `description`, `severity`, `category` (optional) |
| `/incidents/{id}` | GET | l1_analyst (own cases), ir_lead, manager | `incident_detail.html` | `incident` = `{id, title, description, severity, category, status, handoff_note, created_at, updated_at, is_deleted, reporter_name, owner_name}`; `notes` = list of `{body, created_at, author_name}`; `evidence` = list of `{filename, sha256, size_bytes, added_at}` (always empty for l1_analyst); `actions` = list of action names the role can take now; `severities` = list of str |
| `/incidents/{id}/triage` | POST | l1_analyst, ir_lead | 303 to detail | form: `note` |
| `/incidents/{id}/escalate` | POST | l1_analyst | 303 to detail | form: `severity`, `category`, `handoff_note` |
| `/incidents/{id}/false-positive` | POST | l1_analyst (Low/Medium, new/triaged), ir_lead | 303 to detail | form: `note` |
| `/incidents/{id}/take` | POST | ir_lead | 303 to detail | form: none |
| `/incidents/{id}/resolve` | POST | ir_lead | 303 to detail | form: `note` |
| `/incidents/{id}/close` | POST | ir_lead | 303 to detail | form: none |
| `/incidents/{id}/reopen` | POST | ir_lead | 303 to detail | form: `reason` |
| `/incidents/{id}/delete` | POST | ir_lead | 303 to `/incidents` | form: none (soft delete) |
| `/audit` | GET | manager | `audit.html` | `rows` = list of `{at, actor_role, actor_name, action, target_type, target_id, outcome, detail}` (latest 200, `detail` is JSON text) |
| `/users` | GET | admin | `users.html` | `users` = list of `{id, username, email, display_name, role, is_active, created_at}` (never `password_hash`) |
| `/users` | POST | admin | `error.html` (501 for now) | TODO(backend teammate) |
| any error | any | any | `error.html` | `status` = int, `message` = generic text safe to show |

Action names in `actions` and the form each one posts to:
`triage` → `/triage`, `escalate` → `/escalate`, `false_positive` → `/false-positive`, `take` → `/take`,
`resolve` → `/resolve`, `close` → `/close`, `reopen` → `/reopen`, `soft_delete` → `/delete`.
