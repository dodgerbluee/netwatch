"""Numbered, forward-only schema changes, recorded in SQLite's `user_version`.

Tables and columns that existed before numbering are handled by
`session._add_missing_columns`. A released step is never edited; add another.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import stat
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import Connection, text

from netwatch.db.models import Base
from netwatch.logging import get_logger

log = get_logger(__name__)

BACKUPS_KEPT = 3
# This app_config row exists until the file has been rewritten without old plain text.
SCRUB = "scrub_pending"
# Room for the upgrade itself, beside the copy.
SPARE_BYTES = 16 * 1024 * 1024


class NoSpaceError(RuntimeError):
    """There is no room to copy the database, so the upgrade must not begin."""


def _accounts_and_sessions(conn: Connection) -> None:
    """Identify SSO accounts by issuer, and keep only a hash of session tokens."""

    def columns(table: str) -> set[str]:
        return {str(row[1]) for row in conn.execute(text(f"PRAGMA table_info({table})"))}

    if "oidc_issuer" not in columns("users"):
        conn.execute(text("ALTER TABLE users ADD COLUMN oidc_issuer VARCHAR(512) DEFAULT ''"))
        # Left empty for connected accounts: the provider's own issuer can differ from
        # the address an admin typed, so it is recorded at each person's next sign-in.
    if "link_user_id" not in columns("oauth_states"):
        conn.execute(text("ALTER TABLE oauth_states ADD COLUMN link_user_id INTEGER"))

    # Everyone stays signed in: the cookie still holds the token itself.
    for token in [str(row[0]) for row in conn.execute(text("SELECT token FROM sessions"))]:
        if len(token) != 64:
            conn.execute(
                text("UPDATE sessions SET token = :new WHERE token = :old"),
                {"new": hashlib.sha256(token.encode()).hexdigest(), "old": token},
            )

    # Old passwords and tokens may still be readable in unused parts of the file.
    conn.execute(
        text("INSERT OR IGNORE INTO app_config (key, value, updated_at) VALUES (:key, '{}', :now)"),
        {"key": SCRUB, "now": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")},
    )

    # New installations use shorter sessions. This one keeps what it had.
    if conn.execute(text("SELECT count(*) FROM app_config WHERE key = 'auth'")).scalar() == 0:
        conn.execute(
            text("INSERT INTO app_config (key, value, updated_at) VALUES ('auth', :value, :now)"),
            {
                "value": json.dumps({"session_lifetime_days": 30, "session_idle_hours": 0}),
                "now": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S.%f"),
            },
        )


def _invite_makers_and_issuers(conn: Connection) -> None:
    """Record who made an invite, and the exact issuer of each provider."""
    providers = {str(row[1]) for row in conn.execute(text("PRAGMA table_info(oauth_providers)"))}
    if "issuer" not in providers:
        conn.execute(text("ALTER TABLE oauth_providers ADD COLUMN issuer VARCHAR(512) DEFAULT ''"))
    invites = {str(row[1]) for row in conn.execute(text("PRAGMA table_info(invites)"))}
    if "created_by" not in invites:
        # Nobody can tell whether the maker is still an administrator, so these links stop
        # working. They were unused and would have ended within 7 days anyway.
        count = conn.execute(text("SELECT count(*) FROM invites")).scalar()
        conn.execute(text("DROP TABLE invites"))
        Base.metadata.tables["invites"].create(conn)
        if count:
            log.warning("db.invites.cancelled", count=count, help="Make new ones in Admin, Users.")


STEPS: list[Callable[[Connection], None]] = [_accounts_and_sessions, _invite_makers_and_issuers]
LATEST = len(STEPS)


def stored_version(path: Path) -> int | None:
    """The schema version of a Netwatch database, or None if there is none yet."""
    if not path.exists() or path.stat().st_size == 0:
        return None
    conn = sqlite3.connect(path)
    try:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table'").fetchone():
            return None
        return int(conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()


def back_up(path: Path, version: int) -> Path:
    """Copy the database aside before changing it. VACUUM INTO includes the WAL."""
    folder = path.parent / "backups"
    folder.mkdir(mode=0o700, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    copy = folder / f"netwatch-schema{version}-{stamp}.db"
    _need_space(path)
    conn = sqlite3.connect(path, timeout=30)
    try:
        conn.execute("VACUUM INTO ?", (str(copy),))
    except BaseException:
        copy.unlink(missing_ok=True)  # Half a copy is no use and takes up the space.
        raise
    finally:
        conn.close()
    copy.chmod(0o600)
    ours = [old for old, _ in _files(folder.glob("netwatch-schema*.db"))]
    for old in sorted(ours, key=lambda p: p.name[-26:])[:-BACKUPS_KEPT]:
        old.unlink()
    log.info("db.backup.before_upgrade", path=str(copy))
    return copy


def _need_space(path: Path) -> None:
    wal = path.with_name(path.name + "-wal")
    size = path.stat().st_size + (wal.stat().st_size if wal.exists() else 0)
    free = shutil.disk_usage(path.parent).free
    if free < size + SPARE_BYTES:
        message = (
            f"The upgrade needs {(size + SPARE_BYTES) // 1_000_000 + 1} MB free in {path.parent}, "
            f"and there are {free // 1_000_000} MB. Nothing was changed. Free some space and start "
            "again, or start the older image."
        )
        log.error("db.upgrade.no_space", problem=message)
        raise NoSpaceError(message)


def _files(paths: Iterable[Path]) -> list[tuple[Path, os.stat_result]]:
    """Real files only. A link, a folder or something unreadable is not a copy we made."""
    found = []
    for path in paths:
        try:
            status = path.lstat()
        except OSError:
            continue
        if stat.S_ISREG(status.st_mode):
            found.append((path, status))
    return found


def stored_copies(path: Path) -> list[tuple[Path, os.stat_result]]:
    """What `back_up` made, and the database an import replaced. Newest first.

    They stay as they were: passwords and sign-ins may be readable in them.
    """
    replaced = path.with_suffix(path.suffix + ".pre-restore")
    found = _files([*(path.parent / "backups").glob("netwatch-schema*.db"), replaced])
    return sorted(found, key=lambda item: item[1].st_mtime, reverse=True)


def upgrade(conn: Connection, version: int) -> None:
    for number, step in enumerate(STEPS[version:], start=version + 1):
        step(conn)
        conn.execute(text(f"PRAGMA user_version = {number}"))
        log.info("db.upgraded", schema=number)


def mark_new(conn: Connection) -> None:
    conn.execute(text(f"PRAGMA user_version = {LATEST}"))
