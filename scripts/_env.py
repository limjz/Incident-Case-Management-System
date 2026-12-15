"""Environment helpers for the scripts (stdlib only).

The scripts read os.environ. Locally they also fall back to the repo's .env file.
On the VM, deploy.sh exports /etc/incident/owner.env instead, and real environment
variables always win over .env.
"""
import os
import sys
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"


def load_env_file(path: Path = ENV_FILE) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def require(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        sys.exit(f"Missing environment variable {name}. Copy .env.example to .env and fill it in.")
    return value


def owner_conninfo() -> dict:
    """Connection settings for the owner account. Used only by the scripts."""
    return {
        "host": require("DB_HOST"),
        "port": int(require("DB_PORT")),
        "dbname": require("DB_NAME"),
        "user": require("DB_OWNER_USER"),
        "password": require("DB_OWNER_PASS"),
        "connect_timeout": 5,
    }
