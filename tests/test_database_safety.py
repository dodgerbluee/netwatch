"""Upgrades and imports never cost anyone their data."""

from __future__ import annotations

import asyncio
import io
import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from netwatch.config import BootSettings, Settings
from netwatch.db import migrate
from netwatch.db import session as db
from netwatch.db.backup import restore_snapshot
from netwatch.db.models import Device
from netwatch.db.session import dispose_engine, init_db, session_scope
from tests.test_web_security import PASSWORD, app, browser, login

__all__ = ["app"]

LATE = "02:00:00:00:00:77"


def fresh(app):
    return Settings(boot=BootSettings(_env_file=None, data_dir=app.state.settings.data_dir))


def macs(path):
    with closing(sqlite3.connect(path)) as conn:
        return {row[0] for row in conn.execute("SELECT mac FROM devices")}


def copies(app):
    return sorted((app.state.settings.data_dir / "backups").glob("*"))


async def older(app):
    """Leaves the database as an earlier version would."""
    await dispose_engine()
    with closing(sqlite3.connect(app.state.settings.db_path)) as conn:
        conn.execute("PRAGMA user_version = 1")


async def snapshot_of(tmp_path, name="other"):
    """Another installation's database, without devices."""
    elsewhere = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path / name))
    await init_db(elsewhere)
    await dispose_engine()
    return elsewhere.db_path


# ----- upgrades --------------------------------------------------------------------


async def test_a_copy_that_is_not_right_stops_the_upgrade(app, monkeypatch):
    await older(app)

    def damaged(*_):
        raise sqlite3.DatabaseError("The copy is damaged")

    monkeypatch.setattr(migrate, "_check_copy", damaged)
    with pytest.raises(sqlite3.DatabaseError):
        await init_db(fresh(app))
    assert copies(app) == []
    assert migrate.stored_version(app.state.settings.db_path) == 1


def test_a_damaged_copy_is_noticed(tmp_path):
    path = tmp_path / "copy.db"
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("CREATE TABLE devices (mac TEXT PRIMARY KEY)")
        conn.executemany("INSERT INTO devices VALUES (?)", [(f"{n:060}",) for n in range(500)])
    migrate._check_copy(path, 0)
    with pytest.raises(sqlite3.DatabaseError):
        migrate._check_copy(path, 1)
    with path.open("r+b") as file:
        file.seek(3 * 4096)
        file.write(b"\xff" * 4096)
    with pytest.raises(sqlite3.DatabaseError):
        migrate._check_copy(path, 0)


async def test_an_upgrade_that_keeps_failing_keeps_its_first_copy(app, monkeypatch):
    await older(app)

    def broken(_conn):
        raise RuntimeError("invented")

    good = migrate.STEPS
    monkeypatch.setattr(migrate, "STEPS", [good[0], broken])
    with pytest.raises(RuntimeError):
        await init_db(fresh(app))
    await dispose_engine()
    [first] = [path for path in copies(app) if path.suffix == ".db"]
    before = first.read_bytes()
    for _ in range(5):
        with pytest.raises(RuntimeError):
            await init_db(fresh(app))
        await dispose_engine()
    made = [path for path in copies(app) if path.suffix == ".db"]
    assert first in made
    assert len(made) == 2
    assert first.read_bytes() == before

    monkeypatch.setattr(migrate, "STEPS", good)
    await init_db(fresh(app))
    assert first in copies(app)
    assert len(copies(app)) == 2


async def test_a_failed_column_change_stops_the_upgrade(app, monkeypatch):
    await older(app)
    with closing(sqlite3.connect(app.state.settings.db_path)) as conn:
        conn.execute("ALTER TABLE devices DROP COLUMN remembered")

    def broken(*_):
        raise RuntimeError("invented")

    monkeypatch.setattr(db, "_canonicalize_mac_rows", broken)
    with pytest.raises(RuntimeError):
        await init_db(fresh(app))
    with closing(sqlite3.connect(app.state.settings.db_path)) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(devices)")}
    assert "remembered" not in columns
    assert migrate.stored_version(app.state.settings.db_path) == 1


# ----- imports ------------------------------------------------------------------------


async def test_every_import_keeps_what_it_replaced(app, tmp_path):
    settings = app.state.settings
    first, second = await snapshot_of(tmp_path), await snapshot_of(tmp_path, "third")
    await init_db(settings)
    original = macs(settings.db_path)
    await restore_snapshot(settings, first)
    [kept] = settings.data_dir.glob("netwatch.db.pre-restore*")
    await restore_snapshot(settings, second)
    bad = tmp_path / "bad.db"
    with closing(sqlite3.connect(bad)) as conn:
        for table in ("devices", "policies", "sightings", "actions", "users"):
            conn.execute(f"CREATE TABLE {table} (x)")
    with pytest.raises(ValueError, match="Nothing was replaced"):
        await restore_snapshot(settings, bad)
    assert original
    assert copies(app) == []
    assert macs(kept) == original
    assert len(migrate.stored_copies(settings.db_path)) == 2
    async with session_scope() as session:
        assert await session.scalar(text("SELECT count(*) FROM devices")) == 0


async def test_an_import_waits_for_what_is_being_saved(app, tmp_path):
    settings = app.state.settings
    snapshot = await snapshot_of(tmp_path)
    await init_db(settings)
    saving = asyncio.Event()

    async def save():
        async with session_scope() as session:
            session.add(Device(mac=LATE, name="Late"))
            await session.flush()
            saving.set()
            await asyncio.sleep(0.2)

    writer = asyncio.create_task(save())
    await saving.wait()
    importing = asyncio.create_task(restore_snapshot(settings, snapshot))
    await asyncio.sleep(0.05)
    # What comes later waits, and then sees the new database.
    async with session_scope() as session:
        assert await session.scalar(text("SELECT count(*) FROM devices")) == 0
    await asyncio.gather(writer, importing)
    [kept] = settings.data_dir.glob("netwatch.db.pre-restore*")
    assert LATE in macs(kept)


async def test_an_import_is_refused_while_something_keeps_using_the_database(
    app, tmp_path, monkeypatch
):
    settings = app.state.settings
    snapshot = await snapshot_of(tmp_path)
    await init_db(settings)
    monkeypatch.setattr(db, "SECONDS_TO_FINISH", 0.05)
    async with session_scope() as session:
        session.add(Device(mac=LATE, name="Late"))
        await session.flush()
        with pytest.raises(ValueError, match="Nothing was replaced"):
            await restore_snapshot(settings, snapshot)
    assert LATE in macs(settings.db_path)
    assert not list(settings.data_dir.glob("netwatch.db.pre-restore*"))


@pytest.mark.parametrize("good", [True, False])
async def test_background_tasks_stop_for_an_import_and_start_again(app, tmp_path, good):
    did = []

    async def pause():
        did.append("pause")

    async def restart():
        did.append("restart")

    settings = app.state.settings
    content = (await snapshot_of(tmp_path)).read_bytes() if good else b"nonsense"
    await init_db(settings)
    app.state.supervisor = SimpleNamespace(pause_all=pause, restart_all=restart)
    async with browser(app) as client:
        await login(client, "admin")
        form = {"confirm": "REPLACE", "current_password": PASSWORD}
        files = {"snapshot": ("x.db", io.BytesIO(content))}
        response = await client.post("/import", data=form, files=files)
    assert response.is_success is good
    assert did == ["pause", "restart"]
