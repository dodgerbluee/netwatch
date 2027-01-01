"""Commands to run inside the container when the web UI cannot help."""

from __future__ import annotations

import getpass
import os
import sqlite3
import sys
from contextlib import closing

from netwatch.auth.passwords import hash_password
from netwatch.config import Settings


def reset_password(settings: Settings, username: str) -> int:
    """Set a new password, switch the account back on and end its sessions."""
    path = settings.db_path
    if not path.exists():
        print(f"There is no database at {path}.", file=sys.stderr)
        return 1
    owner = path.stat()
    if os.getuid() == 0 and owner.st_uid != 0:
        # `docker exec` starts as root. Files SQLite creates must stay the service's.
        os.setgroups([])
        os.setgid(owner.st_gid)
        os.setuid(owner.st_uid)

    name = username.strip().lower()
    with closing(sqlite3.connect(path, timeout=30)) as conn, conn:
        conn.execute("PRAGMA foreign_keys = ON")
        row = conn.execute("SELECT id FROM users WHERE username = ?", (name,)).fetchone()
        if row is None:
            names = [str(r[0]) for r in conn.execute("SELECT username FROM users WHERE is_admin")]
            print(
                f"No account is called {name}. Administrators: {', '.join(names)}", file=sys.stderr
            )
            return 1
        if sys.stdin.isatty():
            password = getpass.getpass("New password: ")
            if password != getpass.getpass("Again: "):
                print("The passwords do not match.", file=sys.stderr)
                return 1
        else:
            password = sys.stdin.readline().rstrip("\r\n")
        try:
            password_hash = hash_password(password)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 1
        conn.execute(
            "UPDATE users SET password_hash = ?, is_disabled = 0 WHERE id = ?",
            (password_hash, row[0]),
        )
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (row[0],))
        # Whoever had the old password may have left other ways in.
        made = "SELECT 1 FROM pragma_table_info('invites') WHERE name = 'created_by'"
        if conn.execute(made).fetchone():
            conn.execute("DELETE FROM invites WHERE created_by = ?", (row[0],))
        # Half-finished single sign-on connections. Older databases have no such column or table.
        for table, column in (("oauth_states", "link_user_id"), ("pending_links", "user_id")):
            there = "SELECT 1 FROM pragma_table_info(?) WHERE name = ?"
            if conn.execute(there, (table, column)).fetchone():
                conn.execute(f"DELETE FROM {table} WHERE {column} = ?", (row[0],))  # noqa: S608
    print(f"{name} can now sign in with the new password.")
    return 0
