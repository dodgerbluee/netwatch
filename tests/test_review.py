"""Ways to stay locked out, lose a key or leave secrets behind, and the guards against them."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import threading
import time
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest
import structlog
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError

from netwatch.auth import guard
from netwatch.auth.bootstrap import KeyLostError
from netwatch.auth.guard import Limiter, by_account
from netwatch.auth.names import clean_username
from netwatch.auth.oidc import registry
from netwatch.auth.oidc.providers import BaseOIDCProvider
from netwatch.auth.passwords import AT_ONCE, WAITING, in_turn
from netwatch.cli import reset_password
from netwatch.config import BootSettings, Settings
from netwatch.db import migrate
from netwatch.db.models import Invite, OAuthProvider, OAuthState, SsoConnection, User
from netwatch.db.session import dispose_engine, init_db, session_scope
from netwatch.web.app import create_app
from tests.test_accounts import NEW_PASSWORD, UNIFI, finish, person, png, sso, subjects
from tests.test_web_security import PASSWORD, app, browser, login, user_id

__all__ = ["app", "sso"]

PROVIDER = {"display_name": "Home", "issuer_url": "https://id.example.com", "client_id": "id"}


async def change(who, /, **values):
    async with session_scope() as session:
        await session.execute(update(User).where(User.username == who).values(**values))


async def link(who, subject="s-1", provider="home", issuer="https://id.example.com"):
    """Connect this account to a provider that exists, in place of any it had there."""
    async with session_scope() as session:
        at = await session.scalar(select(OAuthProvider.id).where(OAuthProvider.name == provider))
        user = await session.scalar(select(User.id).where(User.username == who))
        row = SsoConnection(user_id=user, provider_id=at, issuer=issuer, subject=subject)
        await session.merge(row)


def fresh(app):
    return Settings(boot=BootSettings(_env_file=None, data_dir=app.state.settings.data_dir))


# ----- accounts without a way in ----------------------------------------------


async def test_an_account_without_a_way_in_is_reported_and_not_matched_by_name(app, sso):
    await change("viewer", password_hash="")
    sso.username = "viewer"
    async with browser(app) as client:
        assert await finish(client) == "/login?error=sso_name_no_password"
        page = (await client.get("/login?error=sso_name_no_password")).text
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
        await change("viewer", is_admin=True, password_hash="")
        assert (await client.put(url, json=demote)).status_code == 409
        assert (await client.delete(url)).status_code == 409
        # One with a working provider does, and then that provider has to stay.
        await link("viewer", "s-2")
        await change("admin", password_hash="")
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

        link = await invite(is_admin=True, current_password=PASSWORD)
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
        secret = {"client_secret": "x", "current_password": PASSWORD}
        added = await client.post("/api/ui/admin/providers", json=PROVIDER | secret)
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
        assert (await client.put(where, json=PROVIDER | secret)).is_success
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


@pytest.fixture
def start(tmp_path):
    """Runs the start script as "root". `chown` and `setpriv` are stand-ins: real ones need root."""
    tools, data, log = tmp_path / "bin", tmp_path / "data", tmp_path / "log"
    tools.mkdir()
    data.mkdir()
    script = (Path(__file__).parents[1] / "docker-entrypoint.sh").read_text()
    entry = tmp_path / "entry.sh"
    # Nothing here belongs to root, so hand over what is not root's instead.
    entry.write_text(script.replace("-user 0", "! -user 0"))
    for name, body in {
        "id": "echo 0",
        "chown": f'echo "$@" >> {log}',
        "setpriv": 'shift 3; AS=netwatch exec "$@"',
        "netwatch": f'echo "started as ${{AS:-root}}" >> {log}',
    }.items():
        (tools / name).write_text(f"#!/bin/sh\n{body}\n")
        (tools / name).chmod(0o755)
    env = {"PATH": f"{tools}:{os.environ['PATH']}", "NETWATCH_DATA_DIR": str(data)}

    def run():
        subprocess.run(["/bin/sh", str(entry)], env=env, check=True, timeout=20)
        return log.read_text().splitlines()

    return data, run


def test_the_entrypoint_hands_over_only_what_netwatch_writes(start, tmp_path):
    data, run = start
    outside = tmp_path / "outside"
    outside.write_text("not ours")
    for folder in ("backups", "other"):
        (data / folder).mkdir()
    ours = [
        "netwatch.db",
        "netwatch.db.pre-restore",
        ".cookie_secret",
        "backups/netwatch-schema1.db",
    ]
    others = ["compose.yaml", ".env", "other/netwatch.db", "backups/mine.tar", "netwatch.db.old"]
    for name in ours + others:
        (data / name).write_text("x")
    (data / "netwatch.db-wal").symlink_to(outside)
    *owned, started = run()
    assert started == "started as netwatch"
    assert all(line.startswith("-h netwatch:netwatch ") for line in owned)
    changed = {path for line in owned for path in line.split()[2:]}
    home = data.resolve()
    assert changed == {str(home / name) for name in [*ours, "backups"]}


def test_a_read_only_file_does_not_bring_root_back(start):
    data, run = start
    for name in ("netwatch.db.old", "netwatch.db", "netwatch.db-wal", ".cookie_secret"):
        (data / name).write_text("x")
        (data / name).chmod(0o400)
    assert run()[-1] == "started as netwatch"
    assert stat.S_IMODE((data / "netwatch.db").stat().st_mode) == 0o600
    assert stat.S_IMODE((data / ".cookie_secret").stat().st_mode) == 0o600
    assert stat.S_IMODE((data / "netwatch.db.old").stat().st_mode) == 0o400


def test_root_stays_only_when_a_file_could_not_be_handed_over(start):
    data, run = start
    (data / "netwatch.db").symlink_to("/bin/ls")  # Not ours, and not writable.
    assert run()[-1] == "started as root"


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


# ----- second review: what someone controls, and rights that outlive their giver --------------


async def test_a_member_cannot_forge_a_known_browser_for_an_admin(app, sso):
    settings = app.state.settings
    for bad in ("bo\0admin", "bo\nb", "bo\u200bb", "bo\u202eb", "bo\x7fb"):
        with pytest.raises(ValueError, match="invisible"):
            clean_username(bad)
    assert clean_username(" Zoë-李 ") == "zoë-李"

    bad = "x\0admin"
    form = {"username": bad, "password": NEW_PASSWORD, "password_confirm": NEW_PASSWORD}
    async with browser(app) as admin, browser(app) as member, browser(app) as guest:
        await login(admin, "admin")
        await login(member, "viewer")
        rename = {"username": bad, "current_password": PASSWORD}
        assert (await member.put("/api/ui/account/profile", json=rename)).status_code == 400
        assert (await admin.post("/api/ui/admin/users", json=form)).status_code == 400
        where = f"/api/ui/admin/users/{await user_id('viewer')}"
        assert (await admin.put(where, json={"username": bad})).status_code == 400
        link = (await admin.post("/api/ui/admin/invites", json={})).json()["url"]
        assert (await guest.post(link, data=form)).status_code == 400
        sso.username = bad
        assert await finish(guest) == "/login?error=sso_bad_name"
        assert await person(bad) is None

        # Even with such a name already stored, a mark is good for its own account only.
        await change("viewer", username=bad)
        await member.get("/api/ui/session")
        cookie = member.cookies["netwatch_device"]
        device, _, mark = cookie.partition(".")
        for forged in (cookie, f"{device}\\0x.{mark}", f"{device}%00x.{mark}"):
            request = SimpleNamespace(cookies={"netwatch_device": forged})
            assert guard.known_device(request, settings, await person("admin")) == ""
        request = SimpleNamespace(cookies={"netwatch_device": cookie})
        assert guard.known_device(request, settings, await person(bad)) == device
        # An older name like that does not stop an admin from disabling the account.
        assert (await admin.put(where, json={"username": bad, "is_disabled": True})).is_success


async def test_known_browsers_share_a_total_and_end_with_the_password(app, monkeypatch):
    checked = []
    data = {"username": "admin", "password": "wrong"}
    async with (
        browser(app) as one,
        browser(app) as two,
        browser(app) as three,
        browser(app) as stranger,
    ):
        for client in (one, two, three):
            await login(client, "admin")
            await client.get("/api/ui/session")
        away = {"X-Forwarded-For": "100.64.9.9"}
        for _ in range(40):  # A stranger uses up the address and never touches the owner's total.
            await stranger.post("/login", data=data, headers=away)
        with monkeypatch.context() as patch:
            patch.setattr("netwatch.auth.guard.verify_password", lambda *a: bool(checked.append(a)))
            for client in (one, two, three):
                for _ in range(20):
                    await client.post("/login", data=data)
        assert len(checked) == 30

        by_account.reset()
        guard.by_device.reset()
        body = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
        assert (await one.put("/api/ui/account/password", json=body)).is_success
        request = SimpleNamespace(cookies={"netwatch_device": two.cookies["netwatch_device"]})
        assert guard.known_device(request, app.state.settings, await person("admin")) == ""


@pytest.mark.parametrize("end", ["disable", "demote", "delete", "password", "leave", "database"])
async def test_an_invite_ends_with_its_makers_rights(app, end):
    await change("viewer", is_admin=True)
    maker = await user_id("viewer")
    where = f"/api/ui/admin/users/{maker}"
    body, proof = {"username": "viewer", "is_admin": True}, {"current_password": PASSWORD}
    form = {"username": "back", "password": NEW_PASSWORD, "password_confirm": NEW_PASSWORD}
    async with browser(app) as admin, browser(app) as member, browser(app) as guest:
        await login(admin, "admin")
        await login(member, "viewer")
        link = (await member.post("/api/ui/admin/invites", json=body | proof)).json()["url"]
        kept = (await admin.post("/api/ui/admin/invites", json={})).json()["url"]
        made = (await admin.get("/api/ui/admin/invites")).json()
        assert [row["created_by"] for row in made] == ["viewer", "admin"]
        assert (await guest.get(link)).status_code == 200
        if end == "disable":
            assert (await admin.put(where, json=body | {"is_disabled": True})).is_success
        elif end == "demote":
            assert (await admin.put(where, json=body | {"is_admin": False})).is_success
        elif end == "delete":
            assert (await admin.delete(where)).is_success
        elif end == "password":
            assert (
                await admin.put(where, json=body | proof | {"password": NEW_PASSWORD})
            ).is_success
        elif end == "leave":
            gone = await member.request("DELETE", "/api/ui/account", json=proof)
            assert gone.is_success
        else:  # Changed behind Netwatch's back: the invite is still there, and still refused.
            await change("viewer", is_admin=False)
        assert (await guest.get(link)).status_code == 404
        assert (await guest.post(link, data=form)).status_code == 404
        assert await person("back") is None
        if end != "database":
            left = (await admin.get("/api/ui/admin/invites")).json()
            assert [row["created_by"] for row in left] == ["admin"]
        assert (await guest.get(kept)).status_code == 200


async def test_an_unfinished_connection_ends_with_the_sessions(app, sso):
    async with browser(app) as client, browser(app) as admin:
        await login(client, "viewer")
        await login(admin, "admin")
        url = "/api/ui/account/sso/home"
        assert (await client.post(url, json={"current_password": PASSWORD})).is_success
        where = f"/api/ui/admin/users/{await user_id('viewer')}"
        body = {"username": "viewer", "password": NEW_PASSWORD, "current_password": PASSWORD}
        assert (await admin.put(where, json=body)).is_success
        await client.get("/auth/oidc/callback?code=c&state=st")
        assert await subjects("viewer") == {}


async def test_invites_without_a_maker_are_cancelled_by_the_upgrade(app):
    settings = app.state.settings
    await dispose_engine()
    conn = sqlite3.connect(settings.db_path)
    conn.executescript("""
        DROP TABLE invites;
        CREATE TABLE invites (id INTEGER PRIMARY KEY, token VARCHAR(64), note VARCHAR(128),
            is_admin BOOLEAN, expires_at DATETIME);
        INSERT INTO invites VALUES (1, 'x', 'Casey', 1, '2099-01-01 00:00:00.000000');
        ALTER TABLE oauth_providers DROP COLUMN issuer;
        PRAGMA user_version = 1;
    """)
    conn.close()
    with structlog.testing.capture_logs() as logs:
        await init_db(fresh(app))
    assert [e["count"] for e in logs if e["event"] == "db.invites.cancelled"] == [1]
    async with browser(app) as client:
        await login(client, "admin")
        assert (await client.get("/api/ui/admin/invites")).json() == []
        assert (await client.post("/api/ui/admin/invites", json={})).is_success
        assert (await client.get("/api/ui/admin/sign-in")).is_success


async def test_only_one_first_account_is_made_when_two_people_race(tmp_path):
    settings = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path))
    await init_db(settings)
    form = {"password": NEW_PASSWORD, "password_confirm": NEW_PASSWORD}
    async with browser(create_app(settings=settings)) as client:
        names = [f"person{n}" for n in range(6)]
        await asyncio.gather(*(client.post("/setup", data=form | {"username": n}) for n in names))
    async with session_scope() as session:
        assert len((await session.scalars(select(User))).all()) == 1
    await dispose_engine()


async def test_can_sign_in_means_the_exact_issuer(app, sso):
    sso.issuer = "https://id.example.com/o/two"
    await change("viewer", password_hash="", is_admin=True)
    await link("viewer", issuer="https://id.example.com/o/one")

    async def ways(client):
        users = (await client.get("/api/ui/admin/users")).json()
        return {user["username"]: user["can_sign_in"] for user in users}

    async with browser(app) as admin, browser(app) as guest:
        await login(admin, "admin")
        # Another path on the same host is refused at sign-in, so it must not count here.
        assert await finish(guest) != "/"
        assert (await ways(admin))["viewer"] is False
        where = f"/api/ui/admin/users/{await user_id('admin')}"
        assert (await admin.put(where, json={"username": "admin"})).status_code == 409
        # The issuer a provider really reports is kept, even when the typed address differs.
        await link("viewer", issuer="")
        assert await finish(guest) == "/"
        assert (await ways(admin))["viewer"] is True
        await registry.reload(app.state.settings.secret_box)
        assert (await ways(admin))["viewer"] is True


async def test_a_new_provider_with_an_old_name_does_not_inherit_its_people(app, sso):
    await link("viewer", issuer="")
    async with browser(app) as admin, browser(app) as guest:
        await login(admin, "admin")
        [old] = (await admin.get("/api/ui/admin/sign-in")).json()["providers"]
        assert (await admin.delete(f"/api/ui/admin/providers/{old['id']}")).is_success
        new = PROVIDER | {"issuer_url": "https://other.example.com", "client_secret": "x"}
        new["current_password"] = PASSWORD
        assert (await admin.post("/api/ui/admin/providers", json=new)).is_success
        sso.issuer, sso.username = "https://other.example.com", "somebody"
        assert await finish(guest) == "/login?error=sso_no_account"


# ----- second review: disk space and odd files ------------------------------------------------


async def test_a_failed_clean_up_does_not_stop_netwatch(tmp_path, monkeypatch):
    def pending():
        with closing(sqlite3.connect(tmp_path / "netwatch.db")) as conn:
            return conn.execute(
                "SELECT count(*) FROM app_config WHERE key = 'scrub_pending'"
            ).fetchone()[0]

    settings = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path))
    await init_db(settings)
    await dispose_engine()
    with closing(sqlite3.connect(tmp_path / "netwatch.db")) as conn, conn:
        value = json.dumps({"host": "", "password": "plain-invented"})
        conn.execute("REPLACE INTO app_config VALUES ('mqtt', ?, '2026-01-01')", (value,))

    def full():
        raise OperationalError("VACUUM", {}, sqlite3.OperationalError("database or disk is full"))

    with monkeypatch.context() as patch, structlog.testing.capture_logs() as logs:
        patch.setattr("netwatch.db.session.get_engine", full)
        await init_db(settings)
    assert [e["error"] for e in logs if e["event"] == "db.clean_up.failed"] == [
        "database or disk is full"
    ]
    assert settings.mqtt.password == "plain-invented"
    await dispose_engine()
    assert pending() == 1
    await init_db(settings)
    await dispose_engine()
    assert pending() == 0


async def test_an_upgrade_without_room_for_the_copy_changes_nothing(app, monkeypatch):
    path = app.state.settings.db_path
    await dispose_engine()
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("PRAGMA user_version = 0")
    before = path.read_bytes()
    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(free=1_000_000))
    with pytest.raises(migrate.NoSpaceError, match="Nothing was changed"):
        await init_db(fresh(app))
    assert path.read_bytes() == before
    assert list((path.parent / "backups").iterdir()) == []


async def test_odd_files_among_the_copies_are_skipped(app, tmp_path):
    folder = app.state.settings.data_dir / "backups"
    folder.mkdir()
    (folder / "netwatch-schema0-a.db").write_text("old")
    (folder / "netwatch-schema0-b.db").symlink_to(tmp_path / "missing")
    (folder / "netwatch-schema0-c.db").symlink_to("/etc/passwd")
    (folder / "netwatch-schema0-d.db").mkdir()
    async with browser(app) as client:
        await login(client, "admin")
        rows = (await client.get("/api/ui/admin/backups")).json()
        assert [row["name"] for row in rows] == ["netwatch-schema0-a.db"]
    for _ in range(4):  # Pruning steps over them too.
        migrate.back_up(app.state.settings.db_path, migrate.LATEST)
        migrate.tidy_copies(app.state.settings.db_path)
    assert (folder / "netwatch-schema0-d.db").is_dir()
    assert len(migrate.stored_copies(app.state.settings.db_path)) == migrate.BACKUPS_KEPT


# ----- accounts that only have single sign-on --------------------------------------------------


async def test_a_stolen_session_without_a_password_proves_nothing(app, sso, monkeypatch):
    await change("viewer", password_hash="", email="odd")
    await link("viewer", issuer="")  # No issuer yet, as after an upgrade.
    async with browser(app) as client:
        assert await finish(client) == "/"  # Signing in still works, the first time included.
        assert await finish(client) == "/"
        contacted = []
        begin = BaseOIDCProvider.begin_authorization

        async def watched(self, **kwargs):
            contacted.append(self.name)
            return await begin(self, **kwargs)

        monkeypatch.setattr(BaseOIDCProvider, "begin_authorization", watched)
        url = "/api/ui/account"
        same = {"username": "viewer", "email": "odd"}
        for guess in ({}, {"current_password": ""}, {"current_password": "x"}):
            for refused in (
                client.post(url + "/sso/home", json=guess),
                client.request("DELETE", url + "/sso/home", json=guess),
                client.request("DELETE", url, json=guess),
                client.put(url + "/profile", json=same | {"username": "mine"} | guess),
                client.put(url + "/profile", json=same | {"email": "me@example.com"} | guess),
                client.put(
                    url + "/password",
                    json={"current_password": "", "new_password": NEW_PASSWORD} | guess,
                ),
            ):
                response = await refused
                assert response.status_code == 409
                assert "Admin > Users" in response.json()["detail"]
        assert contacted == []

        # A connection that was already under way cannot finish either.
        async with session_scope() as session:
            session.add(
                OAuthState(
                    state="st",
                    provider_name="home",
                    code_verifier="v",
                    nonce="n",
                    redirect_uri="r",
                    next_url="/",
                    link_user_id=await user_id("viewer"),
                )
            )
        sso.subject = "thief"
        client.cookies.set("netwatch_sso", "st", path="/auth/oidc")
        done = await client.get("/auth/oidc/callback?code=c&state=st")
        assert done.headers["location"] == "/settings/account?sso=failed"
        # Name and picture need no proof.
        named = await client.put(url + "/profile", json=same | {"display_name": "Jamie"})
        assert named.is_success
        assert (await client.put(url + "/avatar", content=png(256, 256))).is_success
    now = await person("viewer")
    assert (now.username, now.email, now.display_name) == ("viewer", "odd", "Jamie")
    assert (await subjects("viewer"), now.password_hash) == ({"home": "s-1"}, "")


@pytest.mark.parametrize("way", ["another admin", "reset-password"])
async def test_an_admin_without_a_password_can_get_one(app, sso, monkeypatch, way):
    await change("viewer", is_admin=True)
    await change("admin", password_hash="")
    await link("admin")
    if way == "another admin":
        async with browser(app) as other:
            await login(other, "viewer")
            where = f"/api/ui/admin/users/{await user_id('admin')}"
            body = {"username": "admin", "is_admin": True, "password": NEW_PASSWORD}
            body["current_password"] = PASSWORD
            assert (await other.put(where, json=body)).is_success
    else:
        monkeypatch.setattr("sys.stdin", io.StringIO(NEW_PASSWORD + "\n"))
        assert reset_password(app.state.settings, "admin") == 0
    async with browser(app) as client:
        assert await finish(client) == "/"  # Single sign-on stays connected.
        body = {"current_password": NEW_PASSWORD}
        assert (await client.request("DELETE", "/api/ui/account/sso/home", json=body)).is_success
        assert (await client.post("/api/ui/account/sso/home", json=body)).is_success
    assert (await person("admin")).is_admin
