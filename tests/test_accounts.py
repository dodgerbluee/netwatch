"""Rules about accounts, sessions, saved secrets and single sign-on."""

from __future__ import annotations

import io
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text, update

from netwatch.auth.oidc import registry
from netwatch.auth.oidc.providers import AuthorizationStart, BaseOIDCProvider, OIDCIdentity
from netwatch.cli import reset_password
from netwatch.config import BootSettings, Settings
from netwatch.db import migrate
from netwatch.db.backup import restore_snapshot
from netwatch.db.models import OAuthProvider, Session, SsoConnection, User
from netwatch.db.session import dispose_engine, init_db, session_scope
from netwatch.unifi.client import UnifiClient
from netwatch.version import resolve
from tests.test_web_security import PASSWORD, app, browser, login, user_id

__all__ = ["app"]

NEW_PASSWORD = "another-invented-one"


async def person(username):
    async with session_scope() as session:
        return await session.scalar(select(User).where(User.username == username))


def test_only_a_release_number_is_shown():
    assert resolve("1.4.2") == resolve("v1.4.2") == "1.4.2"
    assert resolve("dev") == resolve("") == "dev"


# ----- requests from other sites --------------------------------------------


async def test_browsers_need_the_csrf_token_and_other_sites_are_refused(app):
    async with browser(app) as client:
        await login(client, "admin")
        url, body = "/api/ui/protection", {"enforcement_enabled": True}
        same = {"Origin": "http://test", "Sec-Fetch-Site": "same-origin"}
        assert (await client.put(url, json=body, headers=same)).status_code == 403
        token = (await client.get("/api/ui/session")).json()["csrf"]
        cross = {"Origin": "https://evil.test", "Sec-Fetch-Site": "cross-site"}
        for headers in (cross, cross | {"X-CSRF-Token": token}):
            assert (await client.put(url, json=body, headers=headers)).status_code == 403
        assert app.state.settings.enforcement_enabled is False
        good = await client.put(url, json=body, headers=same | {"X-CSRF-Token": token})
        assert good.status_code == 200
        assert app.state.settings.enforcement_enabled is True
        assert (await client.post("/logout", headers=cross)).status_code == 403


async def test_a_proxy_that_rewrites_host_does_not_lock_people_out(app):
    async with browser(app) as client:
        response = await client.post(
            "/login",
            data={"username": "admin", "password": PASSWORD},
            headers={"Origin": "http://netwatch.example.com"},
        )
        assert response.status_code == 303


async def test_sign_in_attempts_are_limited(app):
    async with browser(app) as client:
        for _ in range(13):  # Right passwords are never limited.
            assert (await login(client, "admin")).status_code == 303
        data = {"username": "admin", "password": "wrong"}
        codes = [(await client.post("/login", data=data)).status_code for _ in range(13)]
        assert codes == [401] * 12 + [429]


# ----- accounts ---------------------------------------------------------------


async def test_the_last_administrator_stays(app):
    me = await user_id("admin")
    async with browser(app) as client:
        await login(client, "admin")
        url = f"/api/ui/admin/users/{me}"
        for change in ({"is_admin": False}, {"is_admin": True, "is_disabled": True}):
            assert (await client.put(url, json={"username": "admin"} | change)).status_code == 409
        assert (await client.delete(url)).status_code == 409
        gone = await client.request(
            "DELETE", "/api/ui/account", json={"current_password": PASSWORD}
        )
        assert gone.status_code == 409
        other = await user_id("viewer")
        promote = {"username": "viewer", "is_admin": True, "current_password": PASSWORD}
        assert (await client.put(f"/api/ui/admin/users/{other}", json=promote)).is_success
        assert (await client.put(url, json={"username": "admin"})).is_success


async def test_admin_password_reset_ends_sessions(app):
    other = await user_id("viewer")
    async with browser(app) as viewer, browser(app) as admin:
        await login(viewer, "viewer")
        await login(admin, "admin")
        json = {"username": "viewer", "password": "short", "current_password": PASSWORD}
        url = f"/api/ui/admin/users/{other}"
        assert (await admin.put(url, json=json)).status_code == 400
        assert (await admin.put(url, json=json | {"password": NEW_PASSWORD})).is_success
        accept = {"Accept": "application/json"}
        assert (await viewer.get("/api/ui/session", headers=accept)).status_code == 401
        assert (await admin.get("/api/ui/session", headers=accept)).status_code == 200


async def test_the_reset_command_lets_a_disabled_admin_back_in(app, monkeypatch, capsys):
    async with session_scope() as session:
        user = await session.scalar(select(User).where(User.username == "admin"))
        user.is_disabled = True
    for typed, name, code in (("short", "admin", 1), (NEW_PASSWORD, "nobody", 1)):
        monkeypatch.setattr("sys.stdin", io.StringIO(typed + "\n"))
        assert reset_password(app.state.settings, name) == code
    assert "Administrators: admin" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO(NEW_PASSWORD + "\n"))
    assert reset_password(app.state.settings, "Admin") == 0
    async with browser(app) as client:
        form = {"username": "admin", "password": NEW_PASSWORD}
        assert (await client.post("/login", data=form)).status_code == 303


async def test_changing_a_password_signs_out_other_devices_only(app):
    async with browser(app) as here, browser(app) as there:
        await login(here, "viewer")
        await login(there, "viewer")
        body = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
        assert (await here.put("/api/ui/account/password", json=body)).is_success
        accept = {"Accept": "application/json"}
        assert (await here.get("/api/ui/session", headers=accept)).status_code == 200
        assert (await there.get("/api/ui/session", headers=accept)).status_code == 401


async def test_session_tokens_are_stored_hashed_and_expire_when_idle(app):
    async with browser(app) as client:
        await login(client, "viewer")
        token = client.cookies["netwatch_session"]
        async with session_scope() as session:
            assert await session.get(Session, token) is None
            await session.execute(text("UPDATE sessions SET last_seen_at = '2020-01-01 00:00:00'"))
        accept = {"Accept": "application/json"}
        assert (await client.get("/api/ui/session", headers=accept)).status_code == 401


def png(width, height):
    """Only the start of one. Nothing here looks further."""
    size = width.to_bytes(4) + height.to_bytes(4)
    return b"\x89PNG\r\n\x1a\n" + (13).to_bytes(4) + b"IHDR" + size + b"\x08\x02\0\0\0"


def jpeg(width, height):
    size = height.to_bytes(2) + width.to_bytes(2)
    return b"\xff\xd8\xff\xe0\0\x04ab\xff\xc2\0\x11\x08" + size + b"\x03" + bytes(9)


async def test_pictures_are_checked(app):
    async with browser(app) as client:
        await login(client, "viewer")
        url = "/api/ui/account/avatar"
        assert (await client.put(url, content=b"<svg onload=alert(1)>")).status_code == 400
        assert (await client.put(url, content=b"\x89PNG" + b"0" * 300_000)).status_code == 413
        for data in (b"\x89PNG\r\n", png(257, 1), png(1, 60_000), jpeg(300, 300), png(0, 9)):
            assert (await client.put(url, content=data)).status_code == 400
        assert (await client.put(url, content=jpeg(256, 256))).is_success
        assert (await client.put(url, content=png(256, 256))).is_success
        picture = (await client.get("/api/ui/session")).json()["user"]["avatar"]
        assert (await client.get(picture)).headers["content-type"] == "image/png"
        assert (await client.delete(url)).is_success
        assert (await client.get(picture)).status_code == 404


# ----- saved secrets ------------------------------------------------------------

UNIFI = {"host": "https://unifi.example.com", "username": "watcher", "password": "s3cret-value"}


async def test_secrets_are_encrypted_hidden_and_not_sent_to_a_new_address(app, monkeypatch):
    tried = []

    async def fail(client):
        tried.append(client._settings.host)
        raise RuntimeError("refused")

    monkeypatch.setattr(UnifiClient, "__aenter__", fail)
    settings = app.state.settings
    async with browser(app) as client:
        await login(client, "viewer")
        assert (await client.get("/api/ui/integrations")).status_code == 403
    async with browser(app) as client:
        await login(client, "admin")
        url = "/api/ui/integrations/unifi"
        assert (await client.put(url, json=UNIFI)).is_success
        shown = await client.get("/api/ui/integrations")
        assert "s3cret-value" not in shown.text
        assert shown.json()["unifi"]["has_secret"] is True
        assert b"s3cret-value" not in settings.db_path.read_bytes()

        moved = UNIFI | {"host": "https://evil.example.com", "password": ""}
        for attempt in (client.post(url + "/test", json=moved), client.put(url, json=moved)):
            assert (await attempt).status_code == 400
        assert tried == []
        assert (await client.put(url, json=UNIFI | {"password": "", "site": "x"})).is_success
        assert (settings.unifi.password, settings.unifi.site) == ("s3cret-value", "x")
        assert "refused" in (await client.post(url + "/test")).json()["detail"]
        assert (await client.delete(url)).is_success
        assert not settings.unifi.configured


async def test_a_snapshot_works_on_another_installation(app, tmp_path):
    async with browser(app) as client:
        await login(client, "admin")
        assert (await client.put("/api/ui/integrations/unifi", json=UNIFI)).is_success
        snapshot = tmp_path / "moved.db"
        snapshot.write_bytes((await client.get("/export")).content)
    await dispose_engine()

    elsewhere = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path / "elsewhere"))
    await init_db(elsewhere)
    await restore_snapshot(elsewhere, snapshot)
    assert elsewhere.unifi.password == "s3cret-value"
    assert b"s3cret-value" not in elsewhere.db_path.read_bytes()
    assert (await person("admin")).is_admin


async def test_a_bad_snapshot_changes_nothing(app, tmp_path):
    other = tmp_path / "other.db"
    with sqlite3.connect(other) as conn:
        conn.execute("CREATE TABLE unrelated (id)")
    async with browser(app) as client:
        await login(client, "admin")
        form = {"confirm": "REPLACE", "current_password": PASSWORD}
        for content in (b"nonsense", other.read_bytes(), b"SQLite format 3\x00" + b"x" * 200):
            files = {"snapshot": ("x.db", content)}
            response = await client.post("/import", data=form, files=files)
            assert response.status_code == 400
        assert (await client.get("/api/ui/session")).json()["user"]["username"] == "admin"


# ----- single sign-on -------------------------------------------------------------


@pytest.fixture
async def sso(app, monkeypatch):
    """A provider that vouches for whoever `who` says."""
    who = OIDCIdentity(subject="s-1", username="admin", issuer="https://id.example.com")

    async def begin(self, *, redirect_uri):
        return AuthorizationStart(f"https://id.example.com/?r={redirect_uri}", "st", "v", "n")

    async def identify(self, **_):
        return who

    monkeypatch.setattr(BaseOIDCProvider, "begin_authorization", begin)
    monkeypatch.setattr(BaseOIDCProvider, "identify", identify)
    async with session_scope() as session:
        session.add(
            OAuthProvider(
                name="home",
                display_name="Home",
                client_id="id",
                client_secret="secret",
                issuer_url="https://id.example.com",
            )
        )
    await registry.reload(app.state.settings.secret_box)
    yield who
    registry._providers.clear()


async def subjects(name):
    """Who this account is connected to at each provider."""
    return {link.provider.name: link.subject for link in (await person(name)).connections}


async def finish(client, provider="home"):
    start = await client.get("/auth/oidc/login", params={"provider": provider})
    assert start.status_code == 302
    return (await client.get("/auth/oidc/callback?code=c&state=st")).headers["location"]


async def test_a_matching_name_or_email_never_takes_over_an_account(app, sso):
    async with session_scope() as session:
        (await session.scalar(select(User).where(User.username == "admin"))).email = "A@example.com"
    async with browser(app) as client:
        assert await finish(client) == "/auth/oidc/connect"
        assert (await client.get("/api/ui/session")).status_code != 200
        sso.username, sso.email = "someone-else", "a@example.com"
        assert await finish(client) == "/login?error=sso_not_connected"
    assert await subjects("admin") == {}


async def test_connect_then_sign_in_then_disconnect(app, sso):
    async with browser(app) as client:
        await login(client, "admin")
        url, body = "/api/ui/account/sso", {"current_password": PASSWORD}
        assert (await client.post(url + "/home", json={})).status_code == 400
        assert (await client.post(url + "/home", json=body)).is_success
        done = await client.get("/auth/oidc/callback?code=c&state=st")
        assert done.headers["location"] == "/settings/account?sso=connected"
    async with browser(app) as client:
        assert await finish(client) == "/"
        assert (await client.get("/api/ui/session")).json()["user"]["username"] == "admin"
        # Someone else at the same service is not this person.
        sso.subject = "s-2"
        assert await finish(client) == "/login?error=sso_name_connected"
        # The same subject means nobody once the service calls itself something else.
        sso.subject, sso.issuer = "s-1", "https://other.example.com"
        assert await finish(client) == "/auth/oidc/connect"
        assert (await client.request("DELETE", url + "/home", json=body)).is_success
        again = await client.request("DELETE", url + "/home", json=body)
        assert again.status_code == 409
    assert await subjects("admin") == {}


async def test_an_attempt_only_finishes_in_the_browser_that_started_it(app, sso):
    async with browser(app) as attacker, browser(app) as victim:
        await attacker.get("/auth/oidc/login", params={"provider": "home"})
        response = await victim.get("/auth/oidc/callback?code=c&state=st")
        assert response.headers["location"] == "/login?error=sso_expired"


async def test_sso_only_accounts_keep_their_way_in(app, sso):
    sso.username = "newcomer"
    async with browser(app) as client:
        assert await finish(client) == "/"
        gone = await client.request("DELETE", "/api/ui/account/sso/home", json={})
        assert gone.status_code == 409
    # Connected before issuers were recorded.
    async with session_scope() as session:
        await session.execute(update(SsoConnection).values(issuer=""))
    async with browser(app) as client:
        assert await finish(client) == "/"
    [link] = (await person("newcomer")).connections
    assert link.issuer == "https://id.example.com"


# ----- upgrades --------------------------------------------------------------------


async def test_upgrade_keeps_sessions_and_settings_and_backs_up(tmp_path):
    settings = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path))
    await init_db(settings)
    async with session_scope() as session:
        session.add(User(id=1, username="alex", is_admin=True))
    await dispose_engine()
    now = datetime.now(UTC)
    yesterday = (now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S.%f")
    recently = (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S.%f")
    with sqlite3.connect(settings.db_path) as conn:
        conn.executescript(f"""
            DROP TABLE sso_connections;
            ALTER TABLE users ADD COLUMN oidc_provider VARCHAR(64) DEFAULT '';
            ALTER TABLE users ADD COLUMN oidc_subject VARCHAR(255) DEFAULT '';
            CREATE INDEX ix_users_oidc_subject ON users (oidc_subject);
            ALTER TABLE oauth_states DROP COLUMN link_user_id;
            DROP TABLE avatars;
            DELETE FROM app_config;
            INSERT INTO app_config VALUES ('mqtt',
              '{{"host": "mqtt.example.com", "password": "plain"}}', '2026-01-01 00:00:00');
            INSERT INTO sessions VALUES
              ('old-token', 1, '{yesterday}', '2099-01-01 00:00:00', '', '',
              '{recently}');
            PRAGMA user_version = 0;
        """)
    settings = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path))
    for _ in range(2):
        await init_db(settings)
        async with session_scope() as session:
            assert await session.scalar(text("PRAGMA user_version")) == migrate.LATEST
        await dispose_engine()
    assert (settings.auth.session_lifetime_days, settings.auth.session_idle_hours) == (7, 12)
    assert settings.mqtt.password == "plain"
    backups = list((tmp_path / "backups").iterdir())
    assert len(backups) == 1
    with sqlite3.connect(backups[0]) as conn:
        assert conn.execute("SELECT token FROM sessions").fetchall() == [("old-token",)]

    from netwatch.web.app import create_app

    await init_db(settings)
    async with browser(create_app(settings=settings)) as client:
        client.cookies.set("netwatch_session", "old-token")
        assert (await client.get("/api/ui/session")).json()["user"]["username"] == "alex"
    await dispose_engine()


async def test_a_new_installation_has_no_policies(tmp_path):
    settings = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path))
    await init_db(settings)
    async with session_scope() as session:
        assert await session.scalar(text("SELECT count(*) FROM policies")) == 0
    assert (settings.auth.session_lifetime_days, settings.auth.session_idle_hours) == (7, 12)
    assert not (tmp_path / "backups").exists()
    await dispose_engine()


async def test_policies_can_be_added_once_and_deleted(app):
    async with browser(app) as client:
        await login(client, "admin")
        url = "/policies/Attic%20%2F%20Loft"
        assert (await client.post(url, data={"create": "true"})).json()["ssid"] == "Attic / Loft"
        assert (await client.post(url, data={"create": "true"})).status_code == 409
        assert (await client.post(url, data={"vlan": "5"})).is_success
        async with browser(app) as other:
            await login(other, "viewer")
            for refused in (
                other.post(url, data={"vlan": "6"}),
                other.post("/policies/New", data={"create": "true"}),
                other.delete(url),
            ):
                assert (await refused).status_code == 403
            seen = (await other.get("/api/ui/inventory")).json()["policies"]
            assert [(p["ssid"], p["vlan"]) for p in seen] == [("Attic / Loft", 5)]
            # Single devices stay as they were: anyone signed in may block one.
            assert (await other.post("/devices/02:00:00:00:00:01/block")).is_success
        assert (await client.delete(url)).is_success
        assert (await client.delete(url)).status_code == 404
