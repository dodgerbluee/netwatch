"""HTTP-level permission, redirect, and remembered-device checks."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy import select

from netwatch.auth.deps import safe_next
from netwatch.auth.passwords import hash_password
from netwatch.config import BootSettings, Settings
from netwatch.db.models import Device, User
from netwatch.db.session import dispose_engine, init_db, session_scope
from netwatch.web.app import create_app

MAC = "02:00:00:00:00:01"
PASSWORD = "fixture-only"


@pytest.fixture
async def app(tmp_path):
    settings = Settings(boot=BootSettings(_env_file=None, data_dir=tmp_path))
    settings.auth.cookie_secure = False
    await init_db(settings)
    async with session_scope() as session:
        password = hash_password(PASSWORD)
        session.add_all(
            [
                User(username="admin", password_hash=password, is_admin=True),
                User(username="viewer", password_hash=password),
                Device(mac=MAC, name="Phone"),
            ]
        )
    yield create_app(settings=settings)
    await dispose_engine()


def browser(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def login(client, username, destination="/"):
    return await client.post(
        "/login", data={"username": username, "password": PASSWORD, "next": destination}
    )


async def test_only_admins_can_export_or_import_the_database(app):
    async with browser(app) as client:
        await login(client, "viewer")
        assert (await client.get("/export")).status_code == 403
        upload = await client.post(
            "/import", data={"confirm": "REPLACE"}, files={"snapshot": ("x.db", b"x")}
        )
        assert upload.status_code == 403
        assert (await client.get("/api/ui/session")).json()["user"]["is_admin"] is False
    async with browser(app) as client:
        await login(client, "admin")
        assert (await client.get("/export")).content.startswith(b"SQLite format 3")
        assert (await client.get("/api/ui/session")).json()["user"]["is_admin"] is True


@pytest.mark.parametrize(
    "url", ["https://evil.test", "//evil.test", "/\\evil.test", "javascript:alert(1)", "/\t/x", ""]
)
def test_external_login_destinations_are_dropped(url):
    assert safe_next(url) == "/"


async def test_login_keeps_local_destination_and_drops_external(app):
    async with browser(app) as client:
        response = await login(client, "admin", "/history?mac=aa")
        assert response.headers["location"] == "/history?mac=aa"
        response = await client.get("/login", params={"next": "//evil.test"})
        assert response.headers["location"] == "/"


async def test_remember_round_trip(app):
    async with browser(app) as client:
        body = {"macs": [MAC.upper()], "remembered": True}
        denied = await client.post(
            "/api/ui/remember", json=body, headers={"Accept": "application/json"}
        )
        assert denied.status_code == 401
        await login(client, "viewer")
        assert (await client.post("/api/ui/remember", json=body)).json() == {"updated": 1}
        assert (await client.get("/api/ui/inventory")).json()["devices"][0]["remembered"] is True
        body["remembered"] = False
        await client.post("/api/ui/remember", json=body)
        assert (await client.get("/api/ui/inventory")).json()["devices"][0]["remembered"] is False
        body["macs"] = ["02:00:00:00:00:99"]
        assert (await client.post("/api/ui/remember", json=body)).status_code == 404


async def test_verify_requires_a_configured_controller(app):
    async with browser(app) as client:
        await login(client, "admin")
        assert (await client.post("/api/ui/verify")).status_code == 400


async def user_id(username):
    async with session_scope() as session:
        return await session.scalar(select(User.id).where(User.username == username))


def profile(username, password=PASSWORD):
    return {"username": username, "current_password": password}


async def test_user_can_change_own_username(app):
    async with browser(app) as client:
        url = "/api/ui/account/profile"
        assert (await client.put(url, json=profile("x1"))).is_redirect
        await login(client, "viewer")
        assert (await client.put(url, json=profile("newname", "wrong"))).status_code == 400
        response = await client.put(url, json=profile(" NewName "))
        assert response.status_code == 200
        # The current session survives the rename.
        assert (await client.get("/api/ui/session")).json()["user"]["username"] == "newname"
        # A name for display needs no password.
        body = {"username": "newname", "display_name": "New"}
        assert (await client.put(url, json=body)).status_code == 200
    async with browser(app) as client:
        assert (await login(client, "viewer")).status_code == 401
        assert (await login(client, "newname")).status_code == 303


async def test_only_admins_can_rename_other_users(app):
    target = await user_id("admin")
    async with browser(app) as client:
        await login(client, "viewer")
        url = f"/api/ui/admin/users/{target}"
        assert (await client.put(url, json={"username": "owned"})).status_code == 403
    assert await user_id("admin") == target

    target = await user_id("viewer")
    async with browser(app) as client:
        await login(client, "admin")
        url = f"/api/ui/admin/users/{target}"
        assert (await client.put(url, json={"username": "renamed"})).status_code == 200
        missing = await client.put("/api/ui/admin/users/999", json={"username": "abc"})
        assert missing.status_code == 404
    assert await user_id("renamed") == target


@pytest.mark.parametrize("name", ["ADMIN", " a ", "x" * 65])
async def test_invalid_or_taken_usernames_are_rejected(app, name):
    async with browser(app) as client:
        await login(client, "viewer")
        response = await client.put("/api/ui/account/profile", json=profile(name))
        assert response.status_code == (409 if name == "ADMIN" else 400)
    assert await user_id("viewer") is not None
