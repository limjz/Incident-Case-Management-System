"""Database connections. Junzhao only.

The only place that opens database connections. Each app role has its own
PostgreSQL account and pool, built on first use. Never connect as the owner.
"""
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from app.config import LOGIN_DB_ACCOUNT, ROLE_DB_ACCOUNT, get_settings

if TYPE_CHECKING:
    from app.auth import CurrentUser

_pools: dict[str, ConnectionPool] = {}
_lock = threading.Lock()


def _pool(account: str) -> ConnectionPool:
    with _lock:
        pool = _pools.get(account)
        if pool is None:
            s = get_settings()
            pool = ConnectionPool(
                kwargs={
                    "host": s.DB_HOST,
                    "port": s.DB_PORT,
                    "dbname": s.DB_NAME,
                    "user": account,
                    "password": s.db_password(account),
                    "connect_timeout": 5,
                    "row_factory": dict_row,
                    "application_name": f"incident-{account}",
                },
                min_size=1,
                max_size=5,
                timeout=5,       # seconds to wait for a connection before failing
                open=False,
                name=account,
            )
            pool.open(wait=False)
            _pools[account] = pool
        return pool


@contextmanager
def get_conn(user: "CurrentUser") -> Iterator[psycopg.Connection]:
    """A connection for the database account matching user.role, inside one transaction.

    Commits when the block ends normally, rolls back on any exception.
    app.user_id is set for this transaction only, for the row-level security policies.
    """
    account = ROLE_DB_ACCOUNT[user.role]   # KeyError for an unknown role: fail closed
    with _pool(account).connection() as conn, conn.transaction():
        conn.execute("SELECT set_config('app.user_id', %s, true)", (str(user.id),))
        yield conn


@contextmanager
def get_login_conn() -> Iterator[psycopg.Connection]:
    """Connection for the app_login account. Used only by app/auth.py: login and session check."""
    with _pool(LOGIN_DB_ACCOUNT).connection() as conn, conn.transaction():
        yield conn


def close_pools() -> None:
    with _lock:
        for pool in _pools.values():
            pool.close()
        _pools.clear()
