"""Create the tables, database accounts, grants and row-level security.

    python -m scripts.init_db            first-time setup; refuses if the tables exist
    python -m scripts.init_db --reset    local only: drop and rebuild everything

Connects as the owner account (DB_OWNER_USER). Never drops anything without --reset,
and --reset refuses unless APP_ENV is exactly "local". Never prints passwords.
"""
import argparse
import os
import sys
from pathlib import Path

import psycopg
from psycopg import sql

from scripts._env import load_env_file, owner_conninfo, require

DB_DIR = Path(__file__).resolve().parent.parent / "db"
SQL_FILES = ("schema.sql", "roles.sql", "rls.sql")
APP_ACCOUNTS = {
    "app_login": "DB_PASS_LOGIN",
    "app_l1_analyst": "DB_PASS_L1",
    "app_ir_lead": "DB_PASS_IR",
    "app_manager": "DB_PASS_MANAGER",
    "app_admin": "DB_PASS_ADMIN",
}


def reset(conn: psycopg.Connection) -> None:
    print("Reset: dropping schema public and the five app accounts")
    for account in APP_ACCOUNTS:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (account,)).fetchone()
        if exists:
            conn.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(account)))
    conn.execute("DROP SCHEMA IF EXISTS public CASCADE")
    conn.execute("CREATE SCHEMA public")
    for account in APP_ACCOUNTS:
        conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(account)))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reset", action="store_true",
                        help="drop and rebuild everything (APP_ENV=local only)")
    args = parser.parse_args()

    load_env_file()
    if args.reset and os.environ.get("APP_ENV") != "local":
        sys.exit("--reset refused: APP_ENV must be exactly 'local'. Nothing was changed.")
    passwords = {account: require(var) for account, var in APP_ACCOUNTS.items()}

    with psycopg.connect(**owner_conninfo()) as conn:   # one transaction, rolled back on error
        if args.reset:
            reset(conn)
        elif conn.execute("SELECT to_regclass('public.users')").fetchone()[0] is not None:
            sys.exit("The users table already exists, so the database is set up already. "
                     "Nothing was changed. Locally, use --reset to rebuild.")

        for name in SQL_FILES:
            print(f"Running db/{name}")
            conn.execute((DB_DIR / name).read_text(encoding="utf-8"))

        for account, password in passwords.items():
            conn.execute(sql.SQL("ALTER ROLE {} WITH PASSWORD {}").format(
                sql.Identifier(account), sql.Literal(password)))
        print("Set passwords for the five app accounts")
    print("Done. Next: python -m scripts.seed")


if __name__ == "__main__":
    main()
