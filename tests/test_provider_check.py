"""Testing a provider's settings, and an administrator disconnecting someone's single sign-on."""

from __future__ import annotations

from functools import partial
from types import SimpleNamespace
from urllib.parse import parse_qs

import httpx
import pytest
import structlog
from sqlalchemy import func, select, update

from netwatch.auth import guard
from netwatch.auth.oidc import discovery, providers
from netwatch.db.models import Invite, OAuthProvider, PendingLink, Session
from netwatch.db.session import session_scope
from netwatch.secretbox import SecretBox
from tests.test_accounts import finish, person, sso
from tests.test_review import change
from tests.test_web_security import PASSWORD, app, browser, login, user_id

__all__ = ["app", "sso"]

HOME = "https://id.example.com"
OTHER = "https://other.example.com"
TEST = "/api/ui/admin/providers/test"
UNREADABLE = "The saved one can't be read any more. Enter it again."
MORE = "The address works. Enter the client ID and secret to check those too."


@pytest.fixture
def service(monkeypatch):
    """Services at any address. `token` is what they answer to a code; `sent` is what they got."""
    fake = SimpleNamespace(sent=[], doc=None, token=(400, {"error": "invalid_grant"}))

    def answer(request):
        at = f"{request.url.scheme}://{request.url.host}"
        if request.method == "GET":
            names = ["authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri"]
            doc = {"issuer": at} | {name: f"{at}/{name}" for name in names}
            return fake.doc or httpx.Response(200, json=doc)
        fields = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        fake.sent.append((request.url.host, fields))
        status, body = fake.token
        if isinstance(body, dict):
            return httpx.Response(status, json=body)
        return httpx.Response(status, text=body, headers={"Location": OTHER + "/token"})

    client = partial(httpx.AsyncClient, transport=httpx.MockTransport(answer))
    for module in (discovery, providers):
        monkeypatch.setattr(module, "httpx", SimpleNamespace(AsyncClient=client))
    discovery.invalidate_cache()
    yield fake
    discovery.invalidate_cache()


@pytest.fixture
async def saved(app):
    async with session_scope() as session:
        row = OAuthProvider(
            name="home",
            display_name="Home",
            client_id="id",
            client_secret=app.state.settings.secret_box.seal("saved-secret"),
            issuer_url=HOME + "/",
        )
        session.add(row)
        await session.flush()
        return row.id


async def check(app, **body):
    async with browser(app) as client:
        await login(client, "admin")
        response = await client.post(TEST, json=body)
        assert response.status_code == 200, response.text
        return response.json()


@pytest.mark.parametrize(
    ("status", "body", "works", "says"),
    [
        (400, {"error": "invalid_grant"}, True, ""),
        (401, {"error": "invalid_client", "error_description": "No app"}, False, "(No app)"),
        (400, {"error": "unauthorized_client"}, False, "does not accept this client ID and secret"),
        (401, "<p>private page</p>", False, "does not accept this client ID and secret"),
        (400, {"error": "invalid_request"}, None, "could not be checked"),
        (200, {"access_token": "x"}, False, "accepted a code that does not exist"),
        (500, "<p>private page</p>", False, "makes no sense, with status 500"),
        (200, ["odd"], False, "accepted a code"),
    ],
)
async def test_a_made_up_code_shows_whether_the_client_is_right(
    app, service, status, body, works, says
):
    service.token = (status, body if isinstance(body, dict) else str(body))
    result = await check(app, issuer_url=HOME, client_id=" id ", client_secret="typed")
    assert result["works"] is works
    assert says in result["reason"]
    assert "private page" not in result["reason"]
    [(host, sent)] = service.sent
    assert host == "id.example.com"
    assert (sent["client_id"], sent["client_secret"]) == ("id", "typed")
    assert sent["redirect_uri"] == "http://test/auth/oidc/callback"


async def test_without_a_client_only_the_address_is_checked(app, service):
    assert await check(app, issuer_url=HOME) == {"works": None, "reason": MORE}
    assert await check(app, issuer_url=HOME, client_id="id") == {"works": None, "reason": MORE}
    assert service.sent == []


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        (httpx.Response(404), "(404)"),
        (httpx.Response(200, text="<p>private page</p>"), "no OpenID Connect settings"),
        (httpx.Response(200, json=7), "no OpenID Connect settings"),
        (httpx.Response(200, json={"issuer": HOME}), "missing"),
    ],
)
async def test_an_address_that_does_not_work_says_why(app, service, answer, says):
    service.doc = answer
    result = await check(app, issuer_url=HOME, client_id="id", client_secret="typed")
    assert result["works"] is False
    assert result["reason"].startswith("The address does not work.")
    assert says in result["reason"]
    assert "private page" not in result["reason"]
    assert service.sent == []


async def test_the_saved_secret_only_goes_where_it_was_saved_for(app, service, saved):
    for same in ({}, {"issuer_url": HOME, "client_id": "id"}):
        assert (await check(app, id=saved, **same))["works"] is True
        host, sent = service.sent.pop()
        assert (host, sent["client_secret"]) == ("id.example.com", "saved-secret")
    for other in (
        {"issuer_url": OTHER, "client_id": "id"},
        {"issuer_url": HOME + ".evil.test", "client_id": "id"},
        {"issuer_url": "http://id.example.com", "client_id": "id"},
        {"issuer_url": HOME, "client_id": "other"},
    ):
        assert await check(app, id=saved, **other) == {"works": None, "reason": MORE}
    assert service.sent == []
    # A newly typed one may go anywhere.
    await check(app, id=saved, issuer_url=OTHER, client_id="id", client_secret="typed")
    host, sent = service.sent.pop()
    assert (host, sent["client_secret"]) == ("other.example.com", "typed")


async def test_a_secret_that_cannot_be_read_is_asked_for_again(app, service, saved):
    async with session_scope() as session:
        sealed = SecretBox("another key").seal("saved-secret")
        await session.execute(update(OAuthProvider).values(client_secret=sealed))
    result = await check(app, id=saved)
    assert result == {"works": False, "reason": UNREADABLE}
    assert service.sent == []


async def test_who_may_test_and_what(app, service, saved):
    async with browser(app) as client:
        await login(client, "viewer")
        assert (await client.post(TEST, json={"id": saved})).status_code == 403
    async with browser(app) as client:
        await login(client, "admin")
        assert (await client.post(TEST, json={"id": saved + 1})).status_code == 404
        for body in ({}, {"issuer_url": "ftp://id.example.com"}):
            assert (await client.post(TEST, json=body)).status_code == 400
    assert service.sent == []


@pytest.mark.parametrize(
    ("typed", "asked"),
    [
        ("profile, email", ["openid", "profile", "email"]),
        ("groups,openid,groups", ["openid", "groups"]),
        ("", ["openid", "profile", "email"]),
    ],
)
def test_openid_is_always_asked_for(typed, asked):
    row = OAuthProvider(name="n", display_name="N", client_id="c", client_secret="s", scopes=typed)
    assert providers.GenericOIDCProvider(row).scopes == asked


# ----- disconnecting someone -------------------------------------------------

LINK = {"oidc_provider": "home", "oidc_issuer": HOME, "oidc_subject": "s-1"}


async def path_for(username):
    return f"/api/ui/admin/users/{await user_id(username)}/sso"


async def count(model):
    async with session_scope() as session:
        return await session.scalar(select(func.count()).select_from(model))


async def test_an_admin_disconnects_someone_and_they_are_signed_out(app, sso):
    await change("viewer", **LINK)
    viewer = await user_id("viewer")
    async with session_scope() as session:
        session.add(
            PendingLink(
                token="t",
                user_id=viewer,
                password_mark="m",
                provider_name="home",
                issuer=HOME,
                subject="s-2",
            )
        )
    async with browser(app) as one, browser(app) as two, browser(app) as admin:
        assert await finish(one) == "/"
        await login(two, "viewer")
        await login(admin, "admin")
        assert await count(Session) == 3
        with structlog.testing.capture_logs() as logs:
            assert (await admin.delete(await path_for("viewer"))).json() == {"ok": True}
        [line] = [line for line in logs if line["event"] == "admin.user.sso_disconnected"]
        assert (line["username"], line["by"]) == ("viewer", await user_id("admin"))
        for client in (one, two):
            answer = await client.get("/api/ui/session", headers={"Accept": "application/json"})
            assert answer.status_code == 401
        assert (await admin.get("/api/ui/session")).is_success
        assert await count(PendingLink) == 0
        user = await person("viewer")
        assert (user.oidc_provider, user.oidc_issuer, user.oidc_subject) == ("", "", "")
        assert user.password_hash
        # Again there is nothing to disconnect, and the way back is the password.
        assert (await admin.delete(await path_for("viewer"))).status_code == 409
        sso.username = "viewer"
        assert await finish(one) == "/auth/oidc/connect"
        done = await one.post("/auth/oidc/connect", data={"password": PASSWORD})
        assert done.headers["location"] == "/"
    assert (await person("viewer")).oidc_subject == "s-1"


async def test_who_cannot_be_disconnected(app, sso):
    await change("admin", **LINK)
    await change("viewer", **LINK | {"oidc_subject": "s-2"}, password_hash="")
    async with browser(app) as client:
        await login(client, "admin")
        own = await client.delete(await path_for("admin"))
        assert own.status_code == 400
        assert "Settings" in own.json()["detail"]
        stuck = await client.delete(await path_for("viewer"))
        assert stuck.status_code == 409
        assert stuck.json()["detail"] == "Set a password first, or they can't get in"
        assert (await client.delete("/api/ui/admin/users/999/sso")).status_code == 404
        assert (await client.get("/api/ui/session")).is_success
    assert (await person("admin")).oidc_subject == "s-1"
    assert (await person("viewer")).oidc_subject == "s-2"


async def test_only_an_admin_disconnects_others(app, sso):
    await change("admin", **LINK)
    async with browser(app) as client:
        path = await path_for("admin")
        signed_out = await client.delete(path, headers={"Accept": "application/json"})
        assert signed_out.status_code == 401
        await login(client, "viewer")
        assert (await client.delete(path)).status_code == 403
    assert (await person("admin")).oidc_subject == "s-1"


async def test_an_admins_unused_invites_stay(app, sso):
    await change("viewer", is_admin=True, **LINK)
    async with browser(app) as client, browser(app) as admin:
        await login(client, "viewer")
        assert (await client.post("/api/ui/admin/invites", json={})).is_success
        await login(admin, "admin")
        assert (await admin.delete(await path_for("viewer"))).is_success
        assert await count(Invite) == 1
        # Disabling still ends them.
        where = f"/api/ui/admin/users/{await user_id('viewer')}"
        body = {"username": "viewer", "is_admin": True, "is_disabled": True}
        assert (await admin.put(where, json=body)).is_success
    assert await count(Invite) == 0


async def test_marks_from_while_it_was_connected_end(app, sso):
    await change("viewer", **LINK)
    async with browser(app) as client, browser(app) as admin:
        assert await finish(client) == "/"
        await client.get("/api/ui/session")  # Marks this browser as known.
        request = SimpleNamespace(cookies=dict(client.cookies))
        known = partial(guard.known_device, request, app.state.settings)
        assert known(await person("viewer"))
        await login(admin, "admin")
        assert (await admin.delete(await path_for("viewer"))).is_success
        assert not known(await person("viewer"))


@pytest.mark.parametrize("address", [HOME + "/", OTHER])
async def test_a_new_address_disconnects_everyone_from_that_provider(app, service, saved, address):
    await change("viewer", **LINK)
    await change("admin", **LINK | {"oidc_provider": "another", "oidc_subject": "s-3"})
    viewer = await user_id("viewer")
    async with session_scope() as session:
        session.add(
            PendingLink(
                token="t",
                user_id=viewer,
                password_mark="m",
                provider_name="home",
                issuer=HOME,
                subject="s-2",
            )
        )
    moved = address == OTHER
    body = {"display_name": "Home", "issuer_url": address, "client_id": "id"}
    if moved:
        body |= {"client_secret": "typed", "current_password": PASSWORD}
    async with browser(app) as admin:
        await login(admin, "admin")
        assert (await admin.put(f"/api/ui/admin/providers/{saved}", json=body)).is_success
    user = await person("viewer")
    assert (user.oidc_provider, user.oidc_subject) == (("", "") if moved else ("home", "s-1"))
    assert await count(PendingLink) == (0 if moved else 1)
    assert (await person("admin")).oidc_subject == "s-3"


async def test_a_redirect_is_not_followed_with_the_secret(app, service, saved):
    service.token = (307, "")
    result = await check(app, id=saved)
    assert result["works"] is False
    assert [host for host, _ in service.sent] == ["id.example.com"]
