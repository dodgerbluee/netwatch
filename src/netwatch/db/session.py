"""Async session management.

We expose:
- `init_db(settings)`: ensure data dir + run schema migrations.
- `get_engine()`: process-wide AsyncEngine.
- `session_scope()`: context manager that yields an AsyncSession and
  commits on exit (rolls back on exception).
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import Connection, event
from sqlalchemy.engine import Engine  # noqa: F401  re-exported for type clarity
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from netwatch.config import Settings
from netwatch.db import migrate
from netwatch.db.models import Base
from netwatch.logging import get_logger

log = get_logger(__name__)

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None
_open_sessions = 0
# While an import replaces the file: who does it, and what everyone else waits for.
_replacing: tuple[asyncio.Task[Any] | None, asyncio.Event] | None = None
SECONDS_TO_FINISH = 30.0


class DatabaseBusyError(RuntimeError):
    """Something still uses the database, so its file cannot be replaced now."""


async def init_db(settings: Settings) -> None:
    """Create data directory, open engine, and ensure schema exists."""

    global _engine, _session_factory

    data_dir = settings.data_dir
    db_path = settings.db_path
    db_url = settings.db_url
    data_dir.mkdir(parents=True, exist_ok=True)
    log.info("db.open", data_dir=str(data_dir), path=str(db_path), url=db_url)

    version = migrate.stored_version(db_path)
    if version is not None and version < migrate.LATEST:
        await asyncio.to_thread(migrate.back_up, db_path, version)
    elif version is not None and version > migrate.LATEST:
        log.warning("db.newer_than_netwatch", schema=version, supported=migrate.LATEST)

    _engine = create_async_engine(
        db_url,
        echo=False,
        connect_args={"timeout": 30},
        pool_pre_ping=True,
    )

    @event.listens_for(_engine.sync_engine, "connect")
    def _set_sqlite_pragmas(dbapi_conn: Any, _: object) -> None:  # pragma: no cover
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA foreign_keys=ON")
        # Deleted text is overwritten, so a replaced password does not linger in the file.
        cur.execute("PRAGMA secure_delete=ON")
        cur.close()

    async with _engine.begin() as conn:
        # Python's driver does not open a transaction for schema changes itself.
        await conn.exec_driver_sql("BEGIN IMMEDIATE")
        await conn.run_sync(Base.metadata.create_all)
        if version is None:
            await conn.run_sync(migrate.mark_new)
        else:
            await conn.run_sync(_add_missing_columns)
            await conn.run_sync(migrate.upgrade, version)
    if version is not None and version < migrate.LATEST:
        await asyncio.to_thread(migrate.tidy_copies, db_path)

    _session_factory = async_sessionmaker(_engine, expire_on_commit=False)

    from netwatch.auth.bootstrap import ensure_cookie_secret

    await ensure_cookie_secret(settings)
    try:
        await _encrypt_plain_secrets(settings)
    except DBAPIError as exc:
        # A full disk, usually. Watching the network matters more, so start anyway.
        log.error(
            "db.clean_up.failed",
            error=str(exc.orig),
            effect="Old passwords may still be readable in the database file. Free some disk "
            "space and restart. Netwatch tries again at every start.",
        )

    # Load DB-backed config into the settings object.
    await settings.load_from_db()
    await _shorten_sessions(settings)

    from netwatch.auth.oidc import registry as oidc_registry

    await oidc_registry.reload(settings.secret_box)

    from netwatch.auth.access import report_locked_out

    await report_locked_out()


async def _shorten_sessions(settings: Settings) -> None:
    """Earlier versions allowed longer sessions. The saved limits and the sessions that are
    open now come down to what is allowed.
    """
    from sqlalchemy import text

    from netwatch.config import MAX_SESSION_DAYS
    from netwatch.db.config_store import get_config

    saved = await get_config("auth")
    allowed = settings.auth.to_dict()
    limits = ("session_lifetime_days", "session_idle_hours", "cookie_samesite")
    if saved and any(saved.get(key) != allowed[key] for key in limits):
        await settings.save_section("auth", allowed)
        log.info(
            "auth.sessions.limited",
            days=allowed["session_lifetime_days"],
            idle_hours=allowed["session_idle_hours"],
            help="Longer sessions are no longer allowed, so some people sign in again.",
        )
    async with session_scope() as session:
        await session.execute(
            text(
                "UPDATE sessions SET expires_at = datetime(created_at, :longest) "
                "WHERE expires_at > datetime(created_at, :longest, '+1 minute')"
            ),
            {"longest": f"+{MAX_SESSION_DAYS} days"},
        )


async def _encrypt_plain_secrets(settings: Settings) -> None:
    """Earlier versions and imported snapshots hold passwords in plain text."""
    from sqlalchemy import select

    from netwatch.config import SECRET_FIELDS
    from netwatch.db.models import AppConfig, OAuthProvider

    box = settings.secret_box
    async with session_scope() as session:
        for row in (await session.scalars(select(AppConfig))).all():
            fields = SECRET_FIELDS.get(row.key, ())
            sealed = {
                key: box.seal(value) if key in fields and isinstance(value, str) else value
                for key, value in row.value.items()
            }
            if sealed != row.value:
                row.value = sealed
                await session.merge(AppConfig(key=migrate.SCRUB, value={}))
        for provider in (await session.scalars(select(OAuthProvider))).all():
            secret = box.seal(provider.client_secret)
            if secret != provider.client_secret:
                provider.client_secret = secret
                await session.merge(AppConfig(key=migrate.SCRUB, value={}))
        await session.flush()
        pending = await session.get(AppConfig, migrate.SCRUB)
    if pending is not None:
        # Rewrite the file and empty the WAL, so the plain text is really gone. The row
        # goes last: if Netwatch stops halfway, the next start does this again.
        async with get_engine().connect() as conn:
            await conn.exec_driver_sql("VACUUM")
            await conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
        async with session_scope() as session:
            await session.delete(pending)


def _add_missing_columns(conn: Connection) -> None:
    """Columns that are older than the numbered steps. One that fails stops the upgrade,
    and the transaction puts everything back.
    """
    from sqlalchemy import text

    from netwatch.mac import normalize_mac

    columns = {row[1] for row in conn.execute(text("PRAGMA table_info(devices)"))}
    if "controller_blocked" not in columns:
        conn.execute(
            text("ALTER TABLE devices ADD COLUMN controller_blocked BOOLEAN NOT NULL DEFAULT 0")
        )
    if "denied_ssids" not in columns:
        conn.execute(text("ALTER TABLE devices ADD COLUMN denied_ssids JSON NOT NULL DEFAULT '[]'"))
    if "remembered" not in columns:
        conn.execute(text("ALTER TABLE devices ADD COLUMN remembered BOOLEAN NOT NULL DEFAULT 0"))
    # Trust the deployed status over the stale is_blocked column left by the
    # reverted migration. Replaying this step is harmless after conversion.
    conn.execute(
        text("""
        UPDATE devices
        SET controller_blocked = 1,
            status = CASE WHEN (
                SELECT CASE WHEN json_valid(context) THEN json_extract(context, '$.verdict') END
                FROM actions
                WHERE actions.mac = devices.mac AND kind = 'block' AND result = 'ok'
                ORDER BY created_at DESC, id DESC LIMIT 1
            ) = 'notify_wrong_ssid' THEN 'known' ELSE 'unapproved' END
        WHERE status = 'blocked'
    """)
    )

    if "connection_type" not in columns:
        conn.execute(
            text("ALTER TABLE devices ADD COLUMN connection_type VARCHAR(16) DEFAULT 'unknown'")
        )
        log.info("db.migrate.added_column", table="devices", column="connection_type")
    _canonicalize_mac_rows(conn, normalize_mac)

    policy_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(policies)"))}
    if "block_wrong_ssid" not in policy_cols:
        conn.execute(text("ALTER TABLE policies ADD COLUMN block_wrong_ssid BOOLEAN DEFAULT 0"))
        log.info("db.migrate.added_column", table="policies", column="block_wrong_ssid")


def _canonicalize_mac_rows(conn: Connection, normalize_mac: Callable[[str], str]) -> None:
    """Collapse legacy MAC spellings onto lowercase colon-separated keys."""

    from sqlalchemy import text

    device_rows = conn.execute(text("SELECT mac FROM devices")).fetchall()
    groups: dict[str, list[str]] = {}
    for (mac,) in device_rows:
        canonical = normalize_mac(str(mac))
        groups.setdefault(canonical, []).append(str(mac))

    device_cols = [row[1] for row in conn.execute(text("PRAGMA table_info(devices)")).fetchall()]
    quoted_cols = ", ".join(f'"{col}"' for col in device_cols)
    select_cols = ", ".join(":canonical" if col == "mac" else f'"{col}"' for col in device_cols)

    changed = 0
    for canonical, macs in groups.items():
        if macs == [canonical]:
            continue

        keeper = canonical if canonical in macs else macs[0]
        if canonical not in macs:
            conn.execute(
                text(
                    f"INSERT INTO devices ({quoted_cols}) "  # noqa: S608
                    f"SELECT {select_cols} FROM devices WHERE mac = :keeper"
                ),
                {"canonical": canonical, "keeper": keeper},
            )

        for mac in macs:
            if mac == canonical:
                continue
            conn.execute(
                text("UPDATE sightings SET mac = :canonical WHERE mac = :mac"),
                {"canonical": canonical, "mac": mac},
            )
            conn.execute(
                text("UPDATE actions SET mac = :canonical WHERE mac = :mac"),
                {"canonical": canonical, "mac": mac},
            )
            conn.execute(
                text("DELETE FROM devices WHERE mac = :mac"),
                {"mac": mac},
            )
            changed += 1

    if changed:
        log.info("db.migrate.canonicalized_macs", rows=changed)


def get_engine() -> AsyncEngine:
    if _engine is None:
        raise RuntimeError("init_db() must be called before get_engine()")
    return _engine


async def dispose_engine() -> None:
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    if _session_factory is None:
        raise RuntimeError("init_db() must be called before get_session_factory()")
    return _session_factory


@asynccontextmanager
async def only_user() -> AsyncIterator[None]:
    """Holds back every new session, waits for the open ones, and empties the WAL into the
    database file. Until this ends only the caller can use the database.
    """
    global _replacing
    if _replacing is not None:
        raise DatabaseBusyError("Another import is running.")
    done = asyncio.Event()
    _replacing = (asyncio.current_task(), done)
    try:
        await _finish_writing()
        yield
    finally:
        _replacing = None
        done.set()


async def _finish_writing() -> None:
    engine = get_engine()
    deadline = asyncio.get_running_loop().time() + SECONDS_TO_FINISH
    # The pool also knows about connections that were taken without a session.
    while _open_sessions or engine.pool.checkedout():  # type: ignore[attr-defined]
        if asyncio.get_running_loop().time() > deadline:
            raise DatabaseBusyError("Netwatch is still saving something.")
        await asyncio.sleep(0.02)
    async with engine.connect() as conn:
        result = await conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
        busy = result.scalar_one()
    if busy:
        raise DatabaseBusyError("Another program is using the database.")


@asynccontextmanager
async def session_scope() -> AsyncIterator[AsyncSession]:
    global _open_sessions
    while _replacing is not None and _replacing[0] is not asyncio.current_task():
        await _replacing[1].wait()
    factory = get_session_factory()
    _open_sessions += 1
    try:
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise
    finally:
        _open_sessions -= 1
