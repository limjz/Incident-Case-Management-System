# Incident Case Management System

A mini SOC ticketing tool for Northgate Logistics Sdn Bhd, a fictional Malaysian logistics company (CCS6344 Assignment 1).
Analysts log security incidents and hand serious ones to an IR lead. Managers review everything; admins manage accounts.
FastAPI + Jinja2 on PostgreSQL 18, with role-based access enforced in the app and again in the database. All data is synthetic.

Read `CLAUDE.md` before you change anything. Page data contracts are in `docs/PAGE_DATA.md`.

## Run it locally

Windows users: follow `docs/SETUP_WINDOWS.md` first (Python 3.14, Git, Docker Desktop). It walks through the same steps.

```
git clone https://github.com/limjz/Incident-Case-Management-System.git
cd Incident-Case-Management-System
python3.14 -m venv .venv                 # Windows: py -3.14 -m venv .venv
source .venv/bin/activate                # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
cp .env.example .env                     # Windows PowerShell: Copy-Item .env.example .env   (then edit .env, never commit it)
docker compose up -d db                  # PostgreSQL 18 on 127.0.0.1:5432
python -m scripts.init_db                # tables, roles, grants, row-level security
python -m scripts.seed                   # synthetic data
uvicorn app.main:app --reload            # http://127.0.0.1:8000
pytest
```

Broke your local data, or someone changed `db/schema.sql`?

```
python -m scripts.init_db --reset        # wipes and rebuilds; works only when APP_ENV=local
python -m scripts.seed
```

## Seeded accounts

The password for every seeded account is the `SEED_USER_PASSWORD` value in your own `.env`.

| Role | Username |
| --- | --- |
| admin | `admin1` |
| manager | `manager1`, `manager2` |
| ir_lead | `ir.lead1`, `ir.lead2` |
| l1_analyst | `l1.analyst1`, `l1.analyst2`, `l1.analyst3` |

`python -m scripts.seed` creates the accounts above (the tests need them). `python -m scripts.seed --demo`, used on the VM, creates exactly one account per role instead: `admin`, `manager`, `ir.lead` and `l1.analyst`. Make more through the admin page.

## Common problems

- **Port 5432 already in use** (`port is already allocated`). Another PostgreSQL is installed on your laptop. Windows: open `services.msc`, stop "postgresql-x64-..." and set it to Manual, then run `docker compose up -d db` again.
- **Docker not running.** `docker compose up -d db` fails with "cannot connect to the Docker daemon" or a pipe error. Start Docker Desktop and wait until it says "Engine running".
- **Wrong Python version.** `python --version` must print 3.14.x. On Windows use `py -3.14 -m venv .venv`; delete `.venv` and recreate it if it was made with another version.
- **Forgot to copy `.env`.** The app stops with `Invalid configuration: ...` and the scripts say `Missing environment variable ...`. Copy `.env.example` to `.env`.
- **`init_db` says the users table already exists.** The database is already set up. Use `--reset` locally if you want a clean copy.
- **Database tests skipped.** `pytest` prints `LOCAL DATABASE UNREACHABLE`. Start the database, run `init_db` and `seed`, then run `pytest` again.
- **PowerShell refuses to run `Activate.ps1`.** Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.
