#!/usr/bin/env bash
# Deploy the latest code from GitHub to this VM.
# Run as the admin user (not root, not incident_app):
#   ./deploy/deploy.sh              deploy main
#   ./deploy/deploy.sh feat/x       deploy another branch (for testing)
#   ./deploy/deploy.sh --seed       also load the synthetic data (first deploy only)
#
# One-time preparation, run once as the admin user (full steps in the VM checklist):
#   sudo chown "$USER":incident_app /opt/incident
#   git clone <YOUR_GITHUB_REPO_URL> /opt/incident/app     # read-only deploy key if private
#   python3 -m venv /opt/incident/venv
#   /opt/incident/venv/bin/pip install -r /opt/incident/app/requirements.txt
#   sudo chown -R "$USER":incident_app /opt/incident        # AFTER clone and venv
#   sudo chmod -R u=rwX,g=rX,o= /opt/incident
#   sudo find /opt/incident -type d -exec chmod g+s {} +    # new files keep the group
#   sudo cp /opt/incident/app/deploy/incident.service /etc/systemd/system/
#   sudo systemctl daemon-reload && sudo systemctl enable incident
#
# The service user (incident_app) can read the code but cannot change it,
# so a hacked app cannot rewrite its own source.
#
# /etc/incident/owner.env (owned by the admin user, mode 600) must hold:
#   DB_HOST, DB_PORT, DB_NAME, DB_OWNER_USER, DB_OWNER_PASS, SEED_USER_PASSWORD
# The web service never receives these.
set -euo pipefail
umask 027

APP_DIR=/opt/incident/app
VENV=/opt/incident/venv
OWNER_ENV=/etc/incident/owner.env
SEED=0
BRANCH=main

for arg in "$@"; do
  case "$arg" in
    --seed) SEED=1 ;;
    -*) echo "Unknown option: $arg" >&2; exit 2 ;;
    *) BRANCH="$arg" ;;
  esac
done

if [ "$(id -u)" -eq 0 ]; then
  echo "Do not run this as root. Use the admin user." >&2
  exit 1
fi

cd "$APP_DIR"

echo "==> Pulling $BRANCH"
git fetch origin "$BRANCH"
git checkout "$BRANCH"
git pull --ff-only origin "$BRANCH"
echo "    now at $(git rev-parse --short HEAD)"

echo "==> Installing dependencies"
"$VENV/bin/pip" install --quiet -r requirements.txt

if [ "$SEED" -eq 1 ]; then
  echo "==> Seeding synthetic data (uses the owner account)"
  ( set -a; . "$OWNER_ENV"; set +a; "$VENV/bin/python" -m scripts.seed )
fi

echo "==> Restarting the service"
sudo systemctl restart incident
sleep 2

if curl -fsS http://127.0.0.1:8000/health > /dev/null; then
  echo "OK: the app is answering on 127.0.0.1:8000"
else
  echo "FAILED: the app did not answer. Last log lines:" >&2
  sudo journalctl -u incident -n 30 --no-pager >&2
  exit 1
fi
