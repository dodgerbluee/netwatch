"""What lets someone in or makes an admin needs the acting admin's own password."""

from __future__ import annotations

import asyncio
import threading

import pytest
from sqlalchemy import select

from netwatch.auth.guard import ATTEMPTS_PER_ADDRESS
from netwatch.auth.oidc import registry
from netwatch.auth.passwords import AT_ONCE, WAITING, in_turn
from netwatch.db.models import Invite, OAuthProvider, User
from netwatch.db.session import session_scope
from tests.test_accounts import NEW_PASSWORD, person
from tests.test_review import PROVIDER, change, link
from tests.test_web_security import PASSWORD, app, browser, login, user_id

__all__ = ["app"]

OFF = PROVIDER | {"enabled": False}
ROUTES = {
    "add an admin": ("POST", "users", {"username": "x2", "password": NEW_PASSWORD, "is_admin": 1}),
    "promote": ("PUT", "users/{viewer}", {"username": "viewer", "is_admin": True}),
    "promote and rename": ("PUT", "users/{viewer}", {"username": "other", "is_admin": True}),
    "reset a password": ("PUT", "users/{viewer}", {"username": "viewer", "password": NEW_PASSWORD}),
    "invite an admin": ("POST", "invites", {"is_admin": True}),
    "add a provider": (
        "POST",
        "providers",
        PROVIDER | {"display_name": "New", "client_secret": "x"},
    ),
    "turn a provider on": ("PUT", "providers/{provider}", PROVIDER),
}
CHANGES = {
    "address": {"issuer_url": "https://other.example.com", "client_secret": "x"},
    "client": {"client_id": "other"},
    "secret": {"client_secret": "x"},
    "admins": {"default_admin": True},
    "new admins": {"default_admin": True, "auto_register": True},
}
ROUTES |= {
    f"change a provider's {what}": ("PUT", "providers/{provider}", OFF | body)
    for what, body in CHANGES.items()
}


@pytest.fixture
async def ids(app):
    async with session_scope() as session:
        session.add(
            OAuthProvider(
                name="home",
                display_name="Home",
                client_id="id",
                client_secret=app.state.settings.secret_box.seal("s"),
                issuer_url="https://id.example.com",
                enabled=False,
                kind="generic_oidc",
            )
        )
    async with session_scope() as session:
        provider = await session.scalar(select(OAuthProvider.id))
    return {"viewer": await user_id("viewer"), "provider": provider}


async def everything():
    async with session_scope() as session:
        return [
            {column.name: getattr(row, column.name) for column in table.__table__.columns}
            for table in (User, Invite, OAuthProvider)
            for row in await session.scalars(select(table).order_by(table.id))
        ]


@pytest.fixture
def hashed(monkeypatch):
    """The passwords that were hashed to be stored."""
    from netwatch.web import account_api

    real, seen = account_api.hash_password, []
    monkeypatch.setattr(account_api, "hash_password", lambda p: seen.append(p) or real(p))
    return seen


@pytest.mark.parametrize("name", ROUTES)
async def test_the_admins_own_password_is_needed(app, ids, hashed, name):
    method, path, body = ROUTES[name]
    url = "/api/ui/admin/" + path.format(**ids)
    async with browser(app) as client, browser(app) as member:
        await login(client, "admin")
        await login(member, "viewer")
        before = await everything()
        for wrong in ({}, {"current_password": ""}, {"current_password": NEW_PASSWORD}):
            response = await client.request(method, url, json=body | wrong)
            assert response.status_code == 400
            assert "current password" in response.json()["detail"]
        # Nor does someone who is not an admin get anywhere with a right password.
        proof = {"current_password": PASSWORD}
        assert (await member.request(method, url, json=body | proof)).status_code == 403
        assert await everything() == before
        assert hashed == []

        await change("admin", password_hash="")
        before = await everything()
        response = await client.request(method, url, json=body | proof)
        assert response.status_code == 409
        assert "another administrator" in response.json()["detail"]
        assert "reset-password" in response.json()["detail"]
        assert await everything() == before
        assert hashed == []


@pytest.mark.parametrize("name", ROUTES)
async def test_the_right_password_lets_it_through(app, ids, name):
    method, path, body = ROUTES[name]
    async with browser(app) as client:
        await login(client, "admin")
        before = await everything()
        url = "/api/ui/admin/" + path.format(**ids)
        response = await client.request(method, url, json=body | {"current_password": PASSWORD})
        assert response.is_success
        after = await everything()
    assert after != before
    assert not any(PASSWORD in str(row) for row in after)


@pytest.mark.parametrize("name", ROUTES)
async def test_wrong_passwords_run_out_for_that_session_only(app, ids, hashed, name):
    method, path, body = ROUTES[name]
    url = "/api/ui/admin/" + path.format(**ids)
    right = body | {"current_password": PASSWORD}
    async with browser(app) as stolen, browser(app) as owner:
        await login(stolen, "admin")
        await login(owner, "admin")
        before = await everything()
        wrong = body | {"current_password": "wrong"}
        codes = [
            (await stolen.request(method, url, json=wrong)).status_code
            for _ in range(ATTEMPTS_PER_ADDRESS + 1)
        ]
        assert codes == [400] * ATTEMPTS_PER_ADDRESS + [429]
        assert (await stolen.request(method, url, json=right)).status_code == 429
        # It is one limit for everything that asks again.
        mine = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
        assert (await stolen.put("/api/ui/account/password", json=mine)).status_code == 429
        assert await everything() == before
        assert hashed == []
        assert (await owner.put("/api/ui/account/password", json=mine)).is_success


async def test_a_full_queue_changes_nothing_and_is_not_a_guess(app, ids):
    async with browser(app) as client:
        await login(client, "admin")
        before = await everything()
        gate = threading.Event()
        waiting = [asyncio.ensure_future(in_turn(gate.wait, 10)) for _ in range(AT_ONCE + WAITING)]
        await asyncio.sleep(0)
        proof = {"current_password": PASSWORD}
        try:
            for _ in range(3):
                for method, path, body in ROUTES.values():
                    url = "/api/ui/admin/" + path.format(**ids)
                    response = await client.request(method, url, json=body | proof)
                    assert response.status_code == 429
        finally:
            gate.set()
            await asyncio.gather(*waiting)
        assert await everything() == before
        assert (await client.post("/api/ui/admin/invites", json={"is_admin": 1} | proof)).is_success


async def test_everything_else_needs_no_password(app, ids):
    where = f"/api/ui/admin/users/{ids['viewer']}"
    async with browser(app) as client:
        await login(client, "admin")
        # Even an admin who has none can do these.
        await change("admin", password_hash="")
        await link("admin")
        async with session_scope() as session:
            (await session.get(OAuthProvider, ids["provider"])).enabled = True
        await registry.reload(app.state.settings.secret_box)
        new = {"username": "casey", "password": NEW_PASSWORD}
        assert (await client.post("/api/ui/admin/users", json=new)).is_success
        assert (await client.post("/api/ui/admin/invites", json={})).is_success
        body = {"username": "viewer", "display_name": "Jamie"}
        assert (await client.put(where, json=body)).is_success
        await change("viewer", is_admin=True)
        renamed = body | {"username": "jamie", "is_admin": True}
        assert (await client.put(where, json=renamed)).is_success
        assert (await client.put(where, json=renamed | {"is_disabled": True})).is_success
        assert (await client.put(where, json=renamed | {"is_admin": False})).is_success


async def test_a_provider_change_that_lets_nobody_in_needs_no_password(app, ids):
    url = f"/api/ui/admin/providers/{ids['provider']}"
    async with browser(app) as client:
        await login(client, "admin")
        await change("viewer", is_admin=True)  # Someone has to be able to sign in.
        await change("admin", password_hash="")
        for enabled, admins in ((True, True), (False, False)):
            async with session_scope() as session:
                row = await session.get(OAuthProvider, ids["provider"])
                row.enabled, row.auto_register, row.default_admin = enabled, admins, admins
            same = PROVIDER | {"auto_register": admins, "default_admin": admins}
            for some in ({}, {"display_name": "New"}, {"scopes": "openid"}, {"enabled": False}):
                body = same | {"enabled": enabled} | some
                assert (await client.put(url, json=body)).is_success


async def test_an_import_needs_the_admins_own_password(app, monkeypatch):
    from netwatch.db import backup

    real, restored = backup.restore_snapshot, []

    async def restore(settings, source):
        restored.append(source)
        await real(settings, source)

    monkeypatch.setattr(backup, "restore_snapshot", restore)
    async with browser(app) as client, browser(app) as owner:
        await login(client, "admin")
        await login(owner, "admin")
        files = {"snapshot": ("x.db", (await client.get("/export")).content)}
        await change("viewer", display_name="Later")
        before = await everything()
        folder = app.state.settings.data_dir
        kept = sorted(folder.iterdir())
        form, right = {"confirm": "REPLACE"}, {"current_password": PASSWORD}

        async def send(who, more):
            return await who.post("/import", data=form | more, files=files)

        stored = (await person("admin")).password_hash
        await change("admin", password_hash="")
        refused = await send(client, right)
        assert refused.status_code == 409
        assert "another administrator" in refused.json()["detail"]
        await change("admin", password_hash=stored)

        assert (await send(client, {})).status_code == 400
        wrong = {"current_password": "wrong"}
        codes = [(await send(client, wrong)).status_code for _ in range(ATTEMPTS_PER_ADDRESS + 1)]
        assert codes == [400] * ATTEMPTS_PER_ADDRESS + [429]
        assert (await send(client, right)).status_code == 429
        assert restored == []
        assert await everything() == before
        assert sorted(folder.iterdir()) == kept

        assert (await send(owner, right)).is_success
        assert len(restored) == 1
        assert (await person("viewer")).display_name != "Later"


async def test_a_role_that_changes_meanwhile_is_not_waved_through(app, ids, monkeypatch):
    """An edit that looked harmless must not make an admin of someone just demoted."""
    from netwatch.web import admin_api

    await change("viewer", is_admin=True)
    real, seen = admin_api.load_user, []

    async def load(session, who):
        user = await real(session, who)
        seen.append(who)
        if len(seen) == 2:
            user.is_admin = False
        return user

    monkeypatch.setattr(admin_api, "load_user", load)
    async with browser(app) as client:
        await login(client, "admin")
        body = {"username": "viewer", "is_admin": True}
        response = await client.put(f"/api/ui/admin/users/{ids['viewer']}", json=body)
    assert response.status_code == 409
    assert len(seen) == 2
    assert (await person("viewer")).is_admin  # Rolled back, as nothing was saved.
