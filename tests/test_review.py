"""Ways to stay locked out, lose a key or leave secrets behind, and the guards against them."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import stat
import subprocess
import threading
import time
from pathlib import Path

import pytest
import structlog
from sqlalchemy import select, update

from netwatch.auth.bootstrap import KeyLostError
from netwatch.auth.guard import Limiter, by_account
from netwatch.auth.passwords import AT_ONCE, WAITING, in_turn
from netwatch.config import BootSettings, Settings
from netwatch.db.models import Invite, OAuthProvider, User
from netwatch.db.session import dispose_engine, init_db, session_scope
from netwatch.web.app import create_app
from tests.test_accounts import NEW_PASSWORD, UNIFI, finish, person, sso
from tests.test_web_security import PASSWORD, app, browser, login, user_id

__all__ = ["app", "sso"]

PROVIDER = {"display_name": "Home", "issuer_url": "https://id.example.com", "client_id": "id"}


async def change(username, **values):
    async with session_scope() as session:
        await session.execute(update(User).where(User.username == username).values(**values))


def fresh(app):
    return Settings(boot=BootSettings(_env_file=None, data_dir=app.state.settings.data_dir))


# ----- accounts without a way in ----------------------------------------------


async def test_an_account_from_a_removed_provider_is_reported_and_not_matched_by_name(app, sso):
    await change("viewer", password_hash="", oidc_provider="old", oidc_subject="s-9")
    sso.username = "viewer"
    async with browser(app) as client:
        assert await finish(client) == "/login?error=sso_not_connected"
        page = (await client.get("/login?error=sso_not_connected")).text
        assert "ask an administrator" in page
        assert "reset-password" in page
        await login(client, "admin")
        users = (await client.get("/api/ui/admin/users")).json()
        assert {u["username"]: u["can_sign_in"] for u in users} == {"admin": True, "viewer": False}

    await dispose_engine()
    with structlog.testing.capture_logs() as logs:
        await init_db(fresh(app))
    said = [entry for entry in logs if entry["event"] == "auth.accounts.no_way_in"]
    assert [entry["usernames"] for entry in said] == ["viewer"]


async def test_the_last_admin_rule_counts_only_admins_who_can_sign_in(app, sso):
    other, me = await user_id("viewer"), await user_id("admin")
    async with browser(app) as client:
        await login(client, "admin")
        demote = {"username": "admin"}
        url = f"/api/ui/admin/users/{me}"
        # An admin with neither a password nor a provider does not count.
        await change("viewer", is_admin=True, password_hash="", oidc_subject="s-2")
        assert (await client.put(url, json=demote)).status_code == 409
        assert (await client.delete(url)).status_code == 409
        # One with a working provider does, and then that provider has to stay.
        await change("viewer", oidc_provider="home")
        await change("admin", password_hash="", oidc_provider="gone", oidc_subject="s-3")
        async with session_scope() as session:
            provider = await session.scalar(select(OAuthProvider.id))
        where = f"/api/ui/admin/providers/{provider}"
        assert (await client.delete(where)).status_code == 409
        assert (await client.put(where, json=PROVIDER | {"enabled": False})).status_code == 409
        assert (await client.put(where, json=PROVIDER)).is_success
        assert (await client.delete(f"/api/ui/admin/users/{other}")).status_code == 409
        assert (await client.put(url, json=demote)).is_success


async def test_the_first_account_is_made_once(tmp_path):
    settings = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path))
    await init_db(settings)
    form = {"username": "Alex", "password": NEW_PASSWORD, "password_confirm": NEW_PASSWORD}
    async with browser(create_app(settings=settings)) as client:
        assert (await client.post("/setup", data=form | {"username": "a"})).status_code == 400
        assert (await client.post("/setup", data=form)).status_code == 303
        assert (await person("alex")).is_admin
        assert (await client.post("/setup", data=form | {"username": "two"})).status_code == 303
        assert await person("two") is None
    await dispose_engine()


# ----- invites ------------------------------------------------------------------


async def test_an_invite_works_once_and_expires(app):
    form = {"username": "Robin", "password": NEW_PASSWORD, "password_confirm": NEW_PASSWORD}
    async with browser(app) as admin, browser(app) as guest:
        await login(admin, "admin")

        async def invite(**body):
            response = await admin.post("/api/ui/admin/invites", json=body)
            return response.json()["url"]

        link = await invite(note="Robin's phone")
        async with session_scope() as session:
            assert (await session.scalar(select(Invite.token))) not in link
        assert "Join Netwatch" in (await guest.get(link)).text
        short = {"password": "short", "password_confirm": "short"}
        assert (await guest.post(link, data=form | short)).status_code == 400
        assert (await guest.post(link, data=form | {"username": "admin"})).status_code == 400
        assert (await guest.post(link, data=form)).status_code == 303
        user = (await guest.get("/api/ui/session")).json()["user"]
        assert (user["username"], user["is_admin"]) == ("robin", False)
        assert (await guest.get(link)).status_code == 404
        assert (await guest.post(link, data=form | {"username": "two"})).status_code == 404

        link = await invite(is_admin=True)
        async with session_scope() as session:
            expires = await session.scalar(select(Invite.expires_at))
            assert 6.9 < (expires - expires.utcnow()).total_seconds() / 86400 <= 7
            await session.execute(update(Invite).values(expires_at=expires.replace(year=2020)))
        assert (await guest.post(link, data=form | {"username": "two"})).status_code == 404
        assert (await admin.get("/api/ui/admin/invites")).json() == []

        link = await invite()
        [row] = (await admin.get("/api/ui/admin/invites")).json()
        assert (await admin.delete(f"/api/ui/admin/invites/{row['id']}")).is_success
        assert (await guest.get(link)).status_code == 404
        assert await person("two") is None
    async with browser(app) as client:
        await login(client, "viewer")
        assert (await client.post("/api/ui/admin/invites", json={})).status_code == 403


# ----- the key ---------------------------------------------------------------------


async def test_an_empty_key_file_is_replaced_only_while_nothing_needs_it(app):
    key = app.state.settings.data_dir / ".cookie_secret"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    await dispose_engine()
    key.write_text("\n")
    settings = fresh(app)
    await init_db(settings)
    assert len(settings.auth.cookie_secret) > 40
    assert key.read_text() == settings.auth.cookie_secret
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert not list(key.parent.glob(".cookie_secret.*"))

    await settings.save_section("mqtt", {"host": "mqtt.example.com", "password": "s"})
    await dispose_engine()
    key.write_text("")
    with pytest.raises(KeyLostError, match="Restore that file"):
        await init_db(fresh(app))
    assert key.read_text() == ""
    await dispose_engine()


async def test_a_lost_key_is_loud_and_never_saves_an_empty_password(app):
    settings = app.state.settings
    mqtt = {"host": "mqtt.example.com", "port": 1883, "username": "u"}
    async with browser(app) as client:
        await login(client, "admin")
        url = "/api/ui/integrations"
        assert (await client.put(url + "/unifi", json=UNIFI)).is_success
        assert (await client.put(url + "/mqtt", json=mqtt | {"password": "p"})).is_success
        assert (await client.post("/api/ui/api-key")).is_success
        added = await client.post("/api/ui/admin/providers", json=PROVIDER | {"client_secret": "x"})
        assert added.is_success

    settings.auth.cookie_secret = "a different key"
    with structlog.testing.capture_logs() as logs:
        await settings.load_from_db()
    lost = {entry["section"]: entry["effect"] for entry in logs}
    assert set(lost) == {"unifi", "mqtt", "general"}
    assert "monitoring and blocking have stopped" in lost["unifi"]

    async with browser(app) as client:
        await login(client, "admin")
        state = (await client.get(url)).json()
        assert [state[k]["state"] for k in ("unifi", "mqtt", "api")] == ["error"] * 3
        refused = await client.put(url + "/mqtt", json=mqtt)
        assert refused.status_code == 400
        assert "cannot be read" in refused.json()["detail"]
        [provider] = (await client.get("/api/ui/admin/sign-in")).json()["providers"]
        assert provider["needs_secret"] is True
        where = f"/api/ui/admin/providers/{provider['id']}"
        assert (await client.put(where, json=PROVIDER)).status_code == 400
        assert (await client.put(where, json=PROVIDER | {"client_secret": "x"})).is_success
        [provider] = (await client.get("/api/ui/admin/sign-in")).json()["providers"]
        assert provider["needs_secret"] is False
        assert (await client.put(url + "/mqtt", json=mqtt | {"password": "p"})).is_success
        assert settings.mqtt.password == "p"


# ----- what stays on disk --------------------------------------------------------------


async def test_an_admin_can_delete_the_copies_made_before_upgrades(app):
    data = app.state.settings.data_dir
    (data / "backups").mkdir()
    (data / "backups" / "netwatch-schema0-1.db").write_text("old")
    (data / "netwatch.db.pre-restore").write_text("older")
    url = "/api/ui/admin/backups"
    async with browser(app) as client:
        await login(client, "viewer")
        assert (await client.get(url)).status_code == 403
        assert (await client.delete(url + "/netwatch.db.pre-restore")).status_code == 403
        await login(client, "admin")
        names = {row["name"] for row in (await client.get(url)).json()}
        assert names == {"netwatch-schema0-1.db", "netwatch.db.pre-restore"}
        for wrong in ("netwatch.db", ".cookie_secret", "..%2Fnetwatch.db"):
            assert (await client.delete(f"{url}/{wrong}")).status_code == 404
        for name in names:
            assert (await client.delete(f"{url}/{name}")).is_success
        assert (await client.get(url)).json() == []
    assert (data / "netwatch.db").exists()
    assert (data / ".cookie_secret").exists()


def test_the_entrypoint_never_changes_what_a_link_points_to(tmp_path):
    """`chown` and `setpriv` are stand-ins: real ones need root. They record their arguments."""
    tools, data = tmp_path / "bin", tmp_path / "data"
    tools.mkdir()
    data.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("not ours")
    (data / "link").symlink_to(outside)
    script = (Path(__file__).parents[1] / "docker-entrypoint.sh").read_text()
    entry = tmp_path / "entry.sh"
    # `netwatch` is not a user on this machine, so ask for files that are not root's instead.
    entry.write_text(script.replace("! -user netwatch", "! -user 0"))
    log = tmp_path / "log"
    for name, body in {
        "id": "echo 0",
        "chown": f'echo "$@" >> {log}',
        "setpriv": 'shift 3; exec "$@"',
        "netwatch": f"echo started >> {log}",
    }.items():
        (tools / name).write_text(f"#!/bin/sh\n{body}\n")
        (tools / name).chmod(0o755)
    path = f"{tools}:{os.environ['PATH']}"
    env = {"PATH": path, "NETWATCH_DATA_DIR": str(data)}
    subprocess.run(["/bin/sh", str(entry)], env=env, check=True, timeout=20)
    owned, started = log.read_text().splitlines()
    assert started == "started"
    assert owned.startswith("-h netwatch:netwatch ")
    assert f"{data}/./link" in owned
    assert str(outside) not in owned


async def test_a_session_says_how_many_policies_there_are(app):
    async with browser(app) as client:
        await login(client, "admin")
        assert (await client.get("/api/ui/session")).json()["policies"] == 0
        await client.post("/policies/Attic", data={"create": "true"})
        assert (await client.get("/api/ui/session")).json()["policies"] == 1


def test_the_addon_image_and_its_start_script_use_the_same_folder():
    addon = Path(__file__).parents[1] / "addon"
    assert 'NETWATCH_DATA_DIR="/share/netwatch"' in (addon / "run.sh").read_text()
    assert "ENV NETWATCH_DATA_DIR=/share/netwatch" in (addon / "Dockerfile").read_text()


# ----- bursts of sign-ins ------------------------------------------------------------------


async def test_a_burst_of_sign_ins_is_queued_and_the_rest_refused(app, monkeypatch):
    running, most, lock = 0, 0, threading.Lock()

    def slow(password, stored=""):
        nonlocal running, most
        with lock:
            running += 1
            most = max(most, running)
        time.sleep(0.05)
        with lock:
            running -= 1
        return False

    async def guess(client, number):
        data = {"username": f"junk{number}", "password": "wrong"}
        headers = {"X-Forwarded-For": f"198.51.100.{number}"}
        return (await client.post("/login", data=data, headers=headers)).status_code

    async with browser(app) as client:
        with monkeypatch.context() as patch:
            patch.setattr("netwatch.auth.guard.waste_time", slow)
            burst = asyncio.gather(*(guess(client, n) for n in range(80)))
            # Everything else, monitoring included, shares this loop and must keep running.
            longest, last = 0.0, time.monotonic()
            while not burst.done():
                await asyncio.sleep(0.001)
                now = time.monotonic()
                longest, last = max(longest, now - last), now
            codes = await burst
        assert most == AT_ONCE
        assert set(codes) == {401, 429}
        assert codes.count(401) >= AT_ONCE + WAITING
        assert longest < 1
        assert (await login(client, "admin")).status_code == 303


async def test_every_way_to_hash_a_password_answers_429_when_the_queue_is_full(app):
    async with browser(app) as client, browser(app) as guest:
        await login(client, "admin")
        link = (await client.post("/api/ui/admin/invites", json={})).json()["url"]
        new = {"username": "casey", "password": NEW_PASSWORD}
        change = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
        gate = threading.Event()
        waiting = [asyncio.ensure_future(in_turn(gate.wait, 10)) for _ in range(AT_ONCE + WAITING)]
        await asyncio.sleep(0)
        try:
            for _ in range(15):  # More than the guess limit: nothing was checked, so none count.
                assert (await login(guest, "admin")).status_code == 429
            for response in (
                await guest.post(link, data=new | {"password_confirm": NEW_PASSWORD}),
                await client.post("/api/ui/admin/users", json=new),
                await client.put("/api/ui/account/password", json=change),
            ):
                assert response.status_code == 429
            # Someone who hangs up does not free a place before the work has ended.
            waiting[0].cancel()
            await asyncio.sleep(0)
            assert (await login(guest, "admin")).status_code == 429
        finally:
            gate.set()
            await asyncio.gather(*waiting, return_exceptions=True)
        assert (await login(guest, "admin")).status_code == 303
        assert (await guest.get(link)).status_code == 200


def test_junk_attempts_neither_reset_nor_fill_the_counters():
    limiter = Limiter()
    assert [limiter.allow("robin", 30) for _ in range(31)] == [True] * 30 + [False]
    for number in range(50_000):
        limiter.allow(f"junk{number}", 30)
    assert not limiter.allow("robin", 30)
    assert sum(not limiter.allow(f"person{n}", 30) for n in range(100)) <= 2
    assert len(limiter._slots) <= Limiter.SLOTS


async def test_a_stranger_cannot_lock_someone_out(app):
    async def guess(client, address, password="wrong"):
        data = {"username": "admin", "password": password}
        headers = {"X-Forwarded-For": address}
        return (await client.post("/login", data=data, headers=headers)).status_code

    async with browser(app) as mine, browser(app) as stranger, browser(app) as phone:
        away = "100.64.9.9"  # Python counts the documentation ranges as private.
        assert await guess(mine, away, PASSWORD) == 303
        await mine.get("/api/ui/session")
        await mine.post("/api/ui/sign-out", headers={"Accept": "application/json"})
        codes = [await guess(stranger, f"100.64.0.{n}") for n in range(40)]
        assert codes == [401] * 30 + [429] * 10
        assert [await guess(stranger, away) for _ in range(20)] == [429] * 20
        # The browser that was used before still gets in, and so does anyone at home.
        assert await guess(mine, away, PASSWORD) == 303
        assert await guess(phone, "192.168.0.9", PASSWORD) == 303
        # The cookie is no way to guess faster, and it works for its own account only.
        assert [await guess(mine, away) for _ in range(13)] == [401] * 12 + [429]
        other = {"username": "viewer", "password": "wrong"}
        for _ in range(12):
            await mine.post("/login", data=other, headers={"X-Forwarded-For": "100.64.9.8"})
        last = await mine.post("/login", data=other, headers={"X-Forwarded-For": "100.64.9.8"})
        assert last.status_code == 429
        # Strangers do not use up what someone signed in may try either.
        change = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
        assert (await phone.put("/api/ui/account/password", json=change)).is_success


async def test_guesses_sent_at_once_are_counted_before_they_are_checked(app, monkeypatch):
    checked = []
    monkeypatch.setattr("netwatch.auth.guard.verify_password", lambda *a: bool(checked.append(a)))
    async with browser(app) as client:
        data = {"username": "admin", "password": "wrong"}
        await asyncio.gather(*(client.post("/login", data=data) for _ in range(60)))
        for _ in range(3):
            await client.post("/login", data=data)
    assert len(checked) == 12


async def test_oversized_sign_ins_are_refused_before_anything_is_kept(app):
    async def chunks():
        for _ in range(100):
            yield b"a" * 1024

    form = {"Content-Type": "application/x-www-form-urlencoded"}
    async with browser(app) as client:
        big = {"username": "a" * 20_000, "password": "x"}
        assert (await client.post("/login", data=big)).status_code == 413
        assert (await client.post("/login", content=chunks(), headers=form)).is_client_error
        with structlog.testing.capture_logs() as logs:
            long = await client.post("/login", data={"username": "b" * 65, "password": "x"})
        assert long.status_code == 401
        assert "b" * 65 not in long.text + str(logs)
        assert not by_account._slots


# ----- old plain text -------------------------------------------------------------------------


@pytest.mark.parametrize("interrupted", [False, True])
async def test_old_plain_text_is_gone_from_the_raw_files(tmp_path, monkeypatch, interrupted):
    """The file an older version leaves: current values, and replaced ones in free pages."""
    old = [f"invented-secret-{n}-" * size for n, size in enumerate((900, 500, 1))]
    await init_db(Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path)))
    await dispose_engine()
    path = tmp_path / "netwatch.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA secure_delete = OFF")
    conn.execute("PRAGMA user_version = 0")
    for secret in old:
        value = json.dumps({"host": "", "password": secret})
        conn.execute("REPLACE INTO app_config VALUES ('mqtt', ?, '2026-01-01')", (value,))
        conn.commit()
    conn.close()

    def found():
        raw = b"".join(file.read_bytes() for file in tmp_path.glob("netwatch.db*"))
        return [n for n in range(3) if f"invented-secret-{n}-".encode() in raw]

    assert len(found()) > 1
    settings = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path))
    if interrupted:
        with monkeypatch.context() as patch:
            patch.setattr("netwatch.db.session.get_engine", lambda: 1 / 0)
            with pytest.raises(ZeroDivisionError):
                await init_db(settings)
        await dispose_engine()
    await init_db(settings)
    assert settings.mqtt.password == old[-1]
    assert found() == []
    await settings.save_section("mqtt", {"host": "", "password": old[0]})
    assert found() == []
    await dispose_engine()
    assert found() == []
    conn = sqlite3.connect(path)
    left = conn.execute("SELECT count(*) FROM app_config WHERE key = 'scrub_pending'").fetchone()
    conn.close()
    assert left == (0,)
