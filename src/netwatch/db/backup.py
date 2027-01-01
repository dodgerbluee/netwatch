"""Database backup + restore.

Uses SQLite's `VACUUM INTO` to produce a consistent single-file snapshot
even while the service is actively writing — checkpoints the WAL into a
fresh DB file in one atomic operation. Safer than `cp netwatch.db` (which
would skip WAL contents) and faster than stopping the service.

Restore waits for everything that is being saved, swaps the active DB file
and re-opens the engine, without a container restart.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import shutil
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import text

from netwatch.config import SECRET_FIELDS, Settings
from netwatch.db.migrate import LATEST, forget_rejected, stored_copies
from netwatch.logging import get_logger
from netwatch.secretbox import SecretBox

log = get_logger(__name__)

SQLITE_MAGIC = b"SQLite format 3\x00"


# ---------------------------------------------------------------------------
# Export
# ---------------------------------------------------------------------------


async def export_snapshot(settings: Settings, dest: Path) -> Path:
    """Write a consistent SQLite snapshot to `dest`, which must not exist yet.

    Uses `VACUUM INTO`, which reads all committed + WAL data into a single
    defragmented file without touching the live DB or quiescing writers.

    Saved passwords are written in plain text, because the key that encrypts
    them stays on this machine and the snapshot must also work on another one.
    """

    # Defer import to avoid circular dependency.
    from netwatch.db.session import get_engine

    async with get_engine().connect() as conn:
        await conn.execute(text("VACUUM INTO :dest"), {"dest": str(dest)})
    await asyncio.to_thread(_make_portable, dest, settings.secret_box)
    log.info("db.export.done", dest=str(dest))
    return dest


def _make_portable(path: Path, box: SecretBox) -> None:
    def plain(value: str) -> str:
        try:
            return box.open(value)
        except ValueError:
            return ""

    with contextlib.closing(sqlite3.connect(path)) as conn, conn:
        for key, raw in conn.execute("SELECT key, value FROM app_config").fetchall():
            values = json.loads(raw)
            for name in SECRET_FIELDS.get(key, ()):
                if values.get(name):
                    values[name] = plain(values[name])
            conn.execute("UPDATE app_config SET value = ? WHERE key = ?", (json.dumps(values), key))
        for row_id, secret in conn.execute(
            "SELECT id, client_secret FROM oauth_providers"
        ).fetchall():
            conn.execute(
                "UPDATE oauth_providers SET client_secret = ? WHERE id = ?",
                (plain(secret), row_id),
            )


# ---------------------------------------------------------------------------
# Import
# ---------------------------------------------------------------------------


def validate_sqlite_file(path: Path) -> None:
    """Sanity-check an uploaded file before we trust it.

    Raises ValueError if it's not a SQLite 3 database.
    """

    if not path.exists():
        raise ValueError("The file is missing.")
    if path.stat().st_size < len(SQLITE_MAGIC):
        raise ValueError("That is not a SQLite database.")
    with path.open("rb") as fh:
        header = fh.read(len(SQLITE_MAGIC))
    if header != SQLITE_MAGIC:
        raise ValueError("That is not a SQLite database.")


async def restore_snapshot(settings: Settings, source: Path) -> None:
    """Replace the live DB with the contents of `source`.

    The previous database is kept as `netwatch.db.pre-restore-<time>`, and comes back
    if the uploaded one cannot be opened. Earlier copies are left alone.
    """

    from netwatch.db.session import DatabaseBusyError, only_user

    validate_sqlite_file(source)
    await asyncio.to_thread(_validate_schema, source)
    try:
        async with only_user():
            await _replace(settings, source)
    except DatabaseBusyError as exc:
        raise ValueError(f"{exc} Nothing was replaced. Try again in a minute.") from exc


async def _replace(settings: Settings, source: Path) -> None:
    from netwatch.config import MQTTConfig, OPNsenseConfig, UniFiConfig
    from netwatch.db.session import dispose_engine, init_db

    live = settings.db_path
    log.info("db.restore.start", source=str(source), live=str(live))
    await dispose_engine()
    older = {copy for copy, _ in stored_copies(live)}
    try:
        backup = await asyncio.to_thread(_swap_in, source, live)
    except BaseException:
        await init_db(settings)
        raise

    # Sections missing from the snapshot must not survive from the old database.
    settings.unifi = UniFiConfig()
    settings.mqtt = MQTTConfig()
    settings.opnsense = OPNsenseConfig()
    settings.enforcement_enabled = False
    settings.api_key = ""
    try:
        await init_db(settings)
    except Exception as exc:
        log.error("db.restore.failed", error=repr(exc))
        await dispose_engine()
        _drop_wal(live)
        backup.replace(live)
        forget_rejected(live, older)
        await init_db(settings)
        raise ValueError("Netwatch could not open that database. Nothing was replaced.") from exc
    log.info("db.restore.done", live=str(live), backup=str(backup))


def _drop_wal(live: Path) -> None:
    for suffix in ("-wal", "-shm"):
        live.with_name(live.name + suffix).unlink(missing_ok=True)


def _swap_in(source: Path, live: Path) -> Path:
    """Put `source` in place of `live`, and return where the old one went.

    Nobody has the old file open, and its WAL is empty.
    """
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    backup = live.with_name(f"{live.name}.pre-restore-{stamp}")
    # First onto the same disk, which may be slow or fail. The two renames are quick.
    arriving = live.with_name(live.name + ".importing")
    try:
        shutil.copyfile(source, arriving)
        arriving.chmod(0o600)
        live.replace(backup)
        try:
            _drop_wal(live)
            arriving.replace(live)
        except BaseException:
            backup.replace(live)
            raise
    except BaseException:
        arriving.unlink(missing_ok=True)
        raise
    return backup


def _validate_schema(path: Path) -> None:
    """Open the candidate DB and confirm core tables exist.

    Synchronous sqlite3 stdlib so we don't have to spin up another engine.
    """

    required = {"devices", "policies", "sightings", "actions"}
    with contextlib.closing(sqlite3.connect(path)) as conn:
        try:
            rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            whole = conn.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok"
        except sqlite3.DatabaseError as exc:
            raise ValueError("The file is damaged or is not a database.") from exc
    if not whole:
        raise ValueError("The file is damaged or is not a database.")
    tables = {r[0] for r in rows}
    missing = required - tables
    if missing:
        raise ValueError("That is not a Netwatch database.")
    if version > LATEST:
        raise ValueError("That database is from a newer Netwatch. Update Netwatch first.")
