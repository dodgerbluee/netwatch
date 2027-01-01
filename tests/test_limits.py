"""How long sessions last, which proxies are believed, and what the log says."""

from __future__ import annotations

import io
import json
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from sqlite3 import connect
from types import SimpleNamespace

import httpx
import pytest
import structlog
from sqlalchemy import select

from netwatch.auth import guard
from netwatch.cli import reset_password
from netwatch.config import AuthConfig, BootSettings, Settings, proxy_networks
from netwatch.db.models import OAuthState, Session
from netwatch.db.session import dispose_engine, init_db, session_scope
from tests.test_accounts import NEW_PASSWORD, person, sso, subjects
from tests.test_web_security import MAC, PASSWORD, app, browser, login, user_id

__all__ = ["app", "sso"]

SIGN_IN = "/api/ui/admin/sign-in"
FORM = {
    "session_lifetime_days": 7,
    "session_idle_hours": 12,
    "cookie_secure": False,
    "cookie_samesite": "lax",
}
JSON = {"Accept": "application/json"}


@pytest.fixture(autouse=True)
def _forget_proxies():
    guard._unknown_proxies.clear()


# ----- how long sessions last ---------------------------------------------------------


@pytest.mark.parametrize(
    "wrong",
    [
        {"session_lifetime_days": 8},
        {"session_lifetime_days": 0},
        {"session_idle_hours": 13},
        {"session_idle_hours": 0},
        {"cookie_samesite": "none"},
    ],
)
async def test_longer_sessions_are_refused(app, wrong):
    async with browser(app) as client:
        await login(client, "admin")
        assert (await client.put(SIGN_IN, json=FORM | wrong)).status_code == 422
        assert (await client.put(SIGN_IN, json=FORM | {"session_idle_hours": 1})).is_success
    assert app.state.settings.auth.session_idle_hours == 1


@pytest.mark.parametrize(
    "saved",
    [
        {"session_lifetime_days": 365, "session_idle_hours": 0, "cookie_samesite": "none"},
        {"session_lifetime_days": 30, "session_idle_hours": 8760},
        {"cookie_secure": False},
    ],
)
async def test_longer_saved_sessions_come_down(app, saved):
    path = app.state.settings.db_path
    now = datetime.now(UTC)
    async with session_scope() as session:
        owner = await user_id("viewer")
        for name, age in {"a": 1, "b": 8}.items():
            session.add(
                Session(
                    token=name,
                    user_id=owner,
                    created_at=now - timedelta(days=age),
                    expires_at=now + timedelta(days=300),
                )
            )
        kept = now + timedelta(hours=5)
        session.add(Session(token="c", user_id=owner, created_at=now, expires_at=kept))
    await dispose_engine()
    with closing(connect(path)) as conn, conn:
        conn.execute(
            "REPLACE INTO app_config VALUES ('auth', ?, '2026-01-01')", [json.dumps(saved)]
        )
    settings = Settings(boot=BootSettings(_env_file=None, data_dir=path.parent))
    await init_db(settings)
    auth = settings.auth
    assert (auth.session_lifetime_days, auth.session_idle_hours) == (7, 12)
    assert auth.cookie_samesite == "lax"
    assert auth.cookie_secure is saved.get("cookie_secure", True)
    async with session_scope() as session:
        ends = {row.token: row.expires_at for row in (await session.scalars(select(Session)))}
    naive = now.replace(tzinfo=None)
    assert abs(ends["a"] - (naive + timedelta(days=6))) < timedelta(seconds=2)
    assert ends["b"] < naive
    assert ends["c"] == kept.replace(tzinfo=None)


# ----- proxies ---------------------------------------------------------------------------


def asked(peer, forwarded="", trusted=""):
    settings = Settings(auth=AuthConfig(trusted_proxies=trusted))
    return SimpleNamespace(
        client=SimpleNamespace(host=peer),
        headers={"x-forwarded-for": forwarded} if forwarded else {},
        cookies={},
        app=SimpleNamespace(state=SimpleNamespace(settings=settings)),
    )


@pytest.mark.parametrize(
    ("peer", "forwarded", "trusted", "who"),
    [
        ("192.168.1.9", "", "", ("192.168.1.9", "")),
        # Not trusted: what it says is counted, never believed.
        ("172.18.0.2", "203.0.113.5", "", ("172.18.0.2", "203.0.113.5")),
        ("8.8.4.4", "198.51.100.1", "", ("8.8.4.4", "")),
        ("172.18.0.2", "203.0.113.5", "172.18.0.2", ("203.0.113.5", "")),
        ("::ffff:172.18.0.2", "203.0.113.5", "172.18.0.0/16", ("203.0.113.5", "")),
        # Only what the proxy itself added counts, not what the visitor sent along.
        ("172.18.0.2", "8.8.8.8, 192.168.1.50", "172.18.0.2", ("192.168.1.50", "")),
        ("172.18.0.2", "203.0.113.5, 10.0.0.3", "172.18.0.2 10.0.0.3", ("203.0.113.5", "")),
        ("127.0.0.1", "203.0.113.5", "", ("203.0.113.5", "")),
        # The web server already put the visitor in place of a proxy on this machine.
        ("192.168.1.50", "192.168.1.50", "", ("192.168.1.50", "")),
        ("172.18.0.2", "nonsense", "172.18.0.2", ("172.18.0.2", "")),
        ("172.18.0.2", "2001:db8:1:2:3::4", "172.18.0.2", ("2001:db8:1:2::/64", "")),
    ],
)
def test_who_is_asking(peer, forwarded, trusted, who):
    assert guard._who(asked(peer, forwarded, trusted)) == who


def test_changing_the_header_does_not_avoid_the_limit():
    settings = Settings()
    passed = sum(
        guard.allow_attempt(
            guard.what_counts(asked("192.168.1.66", f"203.0.113.{n}"), settings, f"name{n}", None)
        )
        for n in range(250)
    )
    assert passed == guard.ATTEMPTS_PER_UNKNOWN_PROXY


def test_people_behind_an_unknown_proxy_are_counted_apart():
    settings = Settings()

    def guess(address):
        counted = guard.what_counts(asked("172.18.0.2", address), settings, address, None)
        return guard.allow_attempt(counted)

    assert sum(guess("203.0.113.5") for _ in range(50)) == guard.ATTEMPTS_PER_ADDRESS
    assert guess("203.0.113.6")


async def test_an_unknown_proxy_is_named_once(app):
    transport = httpx.ASGITransport(app=app, client=("172.18.0.2", 1))
    headers = {"X-Forwarded-For": "203.0.113.5"}
    async with httpx.AsyncClient(
        transport=transport, base_url="http://test", headers=headers
    ) as client:
        with structlog.testing.capture_logs() as logs:
            await client.get("/login")
            await client.get("/login")
        [line] = [entry for entry in logs if entry["event"] == "auth.proxy.not_trusted"]
        assert line["address"] == "172.18.0.2"
        assert "Trusted proxies" in line["help"]
        await login(client, "admin")
        for wrong in ("proxy.example.com", "0.0.0.0/0", "::/0", "172.18.0.300"):
            body = FORM | {"trusted_proxies": wrong}
            assert (await client.put(SIGN_IN, json=body)).status_code == 400
        body = FORM | {"trusted_proxies": "172.18.0.2,10.0.0.0/24  2001:db8::/32"}
        assert (await client.put(SIGN_IN, json=body)).is_success
        assert (await client.put(SIGN_IN, json=FORM)).is_success  # Left out, it stays.
        shown = (await client.get(SIGN_IN)).json()["sessions"]["trusted_proxies"]
        assert shown == "172.18.0.2, 10.0.0.0/24, 2001:db8::/32"
        await login(client, "viewer")
    async with session_scope() as session:
        where = Session.user_id == await user_id("viewer")
        assert await session.scalar(select(Session.ip).where(where)) == "203.0.113.5"


def test_everyone_is_never_a_proxy():
    assert proxy_networks("") == ()
    with pytest.raises(ValueError, match="everyone"):
        proxy_networks("0.0.0.0/0")


# ----- what ends with a session --------------------------------------------------------


@pytest.mark.parametrize("way", ["/api/ui/sign-out", "/logout"])
async def test_signing_out_ends_a_connection_that_was_started(app, sso, way):
    async with browser(app) as client, browser(app) as other:
        await login(other, "admin")
        await login(client, "viewer")
        body = {"current_password": PASSWORD}
        assert (await client.post("/api/ui/account/sso/home", json=body)).is_success
        await client.post(way)
        done = await client.get("/auth/oidc/callback?code=c&state=st")
        assert done.headers["location"] == "/login?error=sso_expired"
        assert await subjects("viewer") == {}
        assert (await other.get("/api/ui/session", headers=JSON)).is_success


async def test_the_reset_command_ends_a_connection_that_was_started(app, sso, monkeypatch):
    async with browser(app) as client:
        await login(client, "viewer")
        body = {"current_password": PASSWORD}
        assert (await client.post("/api/ui/account/sso/home", json=body)).is_success
        monkeypatch.setattr("sys.stdin", io.StringIO(NEW_PASSWORD + "\n"))
        assert reset_password(app.state.settings, "viewer") == 0
        async with session_scope() as session:
            assert await session.scalar(select(OAuthState.state)) is None


async def test_a_known_browser_is_forgotten_after_a_while(app, monkeypatch):
    async with browser(app) as client:
        await login(client, "viewer")
        await client.get("/api/ui/session")
        cookie = client.cookies["netwatch_device"]
    settings, viewer = app.state.settings, await person("viewer")
    device, expires, mark = cookie.split(".")
    later = f"{device}.{int(expires) + 1}.{mark}"

    def known(value):
        return guard.known_device(
            SimpleNamespace(cookies={"netwatch_device": value}), settings, viewer
        )

    assert known(cookie) == device
    assert known(later) == known(f"{device}.{mark}") == known("") == ""
    now = time.time()
    monkeypatch.setattr(guard.time, "time", lambda: now + 91 * 86400)
    assert known(cookie) == ""


# ----- the log ----------------------------------------------------------------------------


async def test_changes_and_refusals_are_logged(app, monkeypatch):
    with structlog.testing.capture_logs() as logs:
        async with browser(app) as client, browser(app) as viewer:
            await login(client, "admin")
            await login(viewer, "viewer")
            mqtt = {"host": "mqtt.example.com", "username": "u", "password": "very-private"}
            provider = {
                "display_name": "Home",
                "issuer_url": "https://id.example.com",
                "client_id": "id",
                "client_secret": "very-private",
                "current_password": PASSWORD,
            }
            for method, url, options in (
                ("POST", "/policies/Guest", {"data": {"internal_name": "Guests"}}),
                ("DELETE", "/policies/Guest", {}),
                ("POST", f"/devices/{MAC}/owner", {"data": {"owner": "Alex"}}),
                ("PUT", "/api/ui/integrations/mqtt", {"json": mqtt}),
                ("DELETE", "/api/ui/integrations/mqtt", {}),
                ("POST", "/api/ui/api-key", {}),
                ("DELETE", "/api/ui/api-key", {}),
                ("PUT", SIGN_IN, {"json": FORM}),
                ("POST", "/api/ui/admin/providers", {"json": provider}),
                ("PUT", "/api/ui/admin/providers/1", {"json": provider}),
                ("DELETE", "/api/ui/admin/providers/1", {}),
                ("POST", "/api/ui/admin/invites", {"json": {}}),
                ("DELETE", "/api/ui/admin/invites/1", {}),
                ("PUT", "/api/ui/account/profile", {"json": {"username": "admin", "email": ""}}),
            ):
                response = await client.request(method, url, **options)
                assert response.is_success, url
            assert (await viewer.get("/api/ui/admin/users")).status_code == 403
            stale = await client.post("/api/ui/api-key", headers={"Origin": "http://test"})
            assert stale.status_code == 403
            wrong = {"json": {"current_password": "x"}}
            assert (await client.request("DELETE", "/api/ui/account/sso/home", **wrong)).is_error
            cross = {"Sec-Fetch-Site": "cross-site"}
            assert (await client.post("/join/very-private", headers=cross)).status_code == 403
            assert (await client.get("/api/debug?key=very-private")).status_code == 401
            await client.post("/api/ui/sign-out")
    said = {entry["event"] for entry in logs}
    assert said >= {
        "ui.policy.saved",
        "ui.policy.deleted",
        "ui.device.owner_changed",
        "settings.integration.saved",
        "settings.integration.removed",
        "settings.debug_key.created",
        "settings.debug_key.revoked",
        "admin.sessions.changed",
        "admin.provider.added",
        "admin.provider.changed",
        "admin.provider.removed",
        "admin.invite.cancelled",
        "auth.admin_only.refused",
        "auth.csrf.refused",
        "auth.confirm.failed",
        "auth.cross_site.refused",
        "debug_api.refused",
        "auth.sign_out",
    }
    assert "very-private" not in str(logs)
