# Windows setup: run the app on your laptop

This gets the app running on your own Windows laptop at http://127.0.0.1:8000, so you can change pages and logic and see the result straight away.

What runs where:

- **The app (Python)** runs directly on Windows, in a virtual environment.
- **The database (PostgreSQL 18)** runs inside Docker. Docker is just a box that gives everyone the same database with one command, without installing PostgreSQL on Windows.
- **The server (Junzhao's Ubuntu VM)** does not use Docker. Your code gets there later through GitHub. That is why you must never hardcode paths, ports or passwords: read them from `.env`.

Time needed: about 45 to 60 minutes the first time (mostly downloads). After that, starting work takes 1 minute (see "Every day" at the end).

Use **PowerShell** for every command below (Start menu, type "PowerShell").

## Already set up with the old versions?

If you set up before the move to Python 3.14 and PostgreSQL 18, run these once in the repo folder:

```powershell
docker compose down -v                      # deletes the old PostgreSQL 16 local database; a 16 database cannot start on 18
winget install -e --id Python.Python.3.14
Remove-Item -Recurse -Force .venv           # then redo step B2 with py -3.14
```

Then redo steps B4 (start the database) and B5 (build the tables and load test data).

---

## Part A: install the tools (once)

### A1. Check that virtualisation is on

Docker needs it.

1. Press Ctrl+Shift+Esc to open Task Manager, go to **Performance**, then **CPU**.
2. Look for **Virtualization: Enabled**.
3. If it says Disabled, restart, open the BIOS (usually F2, F10 or Del while booting), turn on "Intel VT-x" or "AMD-V / SVM", save and restart. Search your laptop model + "enable virtualization" if unsure.

### A2. Install WSL 2

Docker Desktop runs on WSL 2. Open PowerShell **as Administrator** (right-click, Run as administrator):

```powershell
wsl --install --no-distribution
```

Restart the laptop when it finishes. Then, in a normal PowerShell:

```powershell
wsl --update
wsl --status
```

`wsl --status` should say the default version is 2.

### A3. Install Python 3.14, Git and Docker Desktop

In a normal PowerShell:

```powershell
winget install -e --id Python.Python.3.14
winget install -e --id Git.Git
winget install -e --id Docker.DockerDesktop
```

If `winget` is not found, install them from the websites instead (python.org, git-scm.com, docker.com). For Python, tick **"Add python.exe to PATH"** on the first screen.

Close PowerShell and open a new one, then check:

```powershell
py -3.14 --version
git --version
```

Both must print a version. Python must be **3.14.x** (the server uses 3.14).

### A4. Start Docker Desktop

1. Open **Docker Desktop** from the Start menu. Accept the terms. If it asks, choose **"Use WSL 2"** (not Hyper-V). You can skip signing in.
2. Wait until the bottom-left says **Engine running**.
3. Check it in PowerShell:

```powershell
docker run --rm hello-world
docker compose version
```

You should see "Hello from Docker!" and a version number.

### A5. Allow PowerShell to activate the virtual environment

Windows blocks activation scripts by default. This allows scripts you made locally, for your user only:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

Type `Y` if asked.

### A6. Tell Git who you are

```powershell
git config --global user.name "Your Name"
git config --global user.email "your-github-email@example.com"
```

---

## Part B: get the project running (once)

### B1. Clone the repo

Pick a folder that is **not** inside OneDrive (OneDrive syncing breaks the virtual environment), for example `C:\dev`:

```powershell
mkdir C:\dev -Force
cd C:\dev
git clone <REPO_URL>
cd <REPO_FOLDER>
```

### B2. Create the virtual environment and install packages

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

After activation your prompt starts with `(.venv)`. Every later command assumes it does.

### B3. Create your `.env`

```powershell
Copy-Item .env.example .env
notepad .env
```

For local work you can leave the placeholder values as they are. Rules:

- **Never commit `.env`.** It is already in `.gitignore`. Do not force-add it.
- Do not put a comment on the same line as a value.
- `SEED_USER_PASSWORD` is the password for every seeded test user.

### B4. Start the database

Docker Desktop must be running (Engine running).

```powershell
docker compose up -d db
docker compose ps
```

Wait until the `db` line shows **healthy** (about 10 seconds; run `docker compose ps` again).

### B5. Build the tables and load test data

```powershell
python -m scripts.init_db
python -m scripts.seed
```

### B6. Run the app

```powershell
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000 and log in. The usernames for each role are in `README.md`, and the password is `SEED_USER_PASSWORD` from your `.env`. Stop the app with Ctrl+C.

`--reload` restarts the app every time you save a file, so you see changes by refreshing the browser.

### B7. Run the tests

```powershell
pytest
```

All tests should pass (database tests need step B4 running). If a security test fails, do not change the test to make it pass. Tell the team.

---

## Every day

```powershell
cd C:\dev\<REPO_FOLDER>
git pull
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
docker compose up -d db
uvicorn app.main:app --reload
```

(Start Docker Desktop first if it is not running.)

If someone changed `db/schema.sql`, or your local data is a mess, reset it. This wipes **your local** database only, and refuses to run unless `APP_ENV=local`:

```powershell
python -m scripts.init_db --reset
python -m scripts.seed
```

When you finish for the day you can stop the database (your data is kept):

```powershell
docker compose stop db
```

---

## Common problems

| What you see | Fix |
|---|---|
| `Activate.ps1 cannot be loaded because running scripts is disabled` | Do step A5. |
| `py` or `python` is not recognised | Reinstall Python 3.14 with "Add to PATH" ticked, then open a new PowerShell. |
| Wrong Python version in the venv | Delete the `.venv` folder and redo B2 with `py -3.14`. |
| `docker: error during connect` / `cannot find the file specified` | Docker Desktop is not running. Open it and wait for "Engine running". |
| Docker Desktop says WSL 2 is missing or out of date | Run `wsl --update` in PowerShell, then restart Docker Desktop. |
| Docker Desktop says virtualisation is disabled | Do step A1. |
| `port is already allocated` or `address already in use` for 5432 | Another PostgreSQL is installed on your laptop. Open Services (Win+R, `services.msc`), stop "postgresql-x64-..." and set it to Manual. Then `docker compose up -d db` again. |
| `password authentication failed` | You changed `DB_OWNER_PASS` in `.env` after the database was first created. Run `docker compose down -v` (this deletes your local database), then redo B4 and B5. |
| `connection refused` on 127.0.0.1:5432 | The database is not running or not healthy yet. Run `docker compose ps` and wait for healthy. |
| `ModuleNotFoundError` | The venv is not active (no `(.venv)` in the prompt), or packages are missing. Activate it and run `pip install -r requirements-dev.txt`. |
| `users table already exists` from init_db | The database is already built. Skip init_db, or use `--reset` to rebuild. |
| The app starts but the page shows an error | Look at the PowerShell window running uvicorn: the real error is printed there. Paste it to your AI assistant together with `CLAUDE.md`. |

Still stuck after 20 minutes? Post the exact command and the full error in the group chat instead of guessing further.

---

## Rules that keep the VM move painless

- Every setting comes from `.env`. No `C:\Users\...` paths, no `localhost:5432` written in code, no passwords in code.
- Use forward slashes or `pathlib` for file paths, never backslashes.
- Do not add packages without asking. If you need one, say so in the group, then add it with an exact version to `requirements.txt`.
- Push your work to your own branch and open a pull request (see `CLAUDE.md` section 9).
