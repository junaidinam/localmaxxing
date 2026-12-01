"""Bound coordination/projection database growth without deleting live WALs."""
import sqlite3

MAX_DATABASE_BYTES = 128 * 1024 ** 2


def configure(connection, *, maximum_bytes=MAX_DATABASE_BYTES):
    if type(maximum_bytes) is not int or maximum_bytes < 4096:
        raise ValueError("storage_database_limit_invalid")
    page_size = connection.execute("PRAGMA page_size").fetchone()[0]
    existing = connection.execute("PRAGMA page_count").fetchone()[0]
    # Existing oversized ledgers stay readable, but cannot allocate more pages.
    pages = max(existing, maximum_bytes // page_size, 1)
    connection.execute(f"PRAGMA max_page_count={pages}")
    connection.execute("PRAGMA journal_size_limit=16777216")
    connection.execute("PRAGMA wal_autocheckpoint=256")
    return connection


def connect(path, **kwargs):
    connection = sqlite3.connect(path, **kwargs)
    try:
        return configure(connection)
    except BaseException:
        connection.close()
        raise
