"""Someone new at single sign-on whose username is taken here: Connect your account."""

from __future__ import annotations

import asyncio
import io
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update

from netwatch.auth import guard
from netwatch.auth.connect import purge
from netwatch.auth.guard import ATTEMPTS_PER_ADDRESS
from netwatch.auth.oidc import registry
from netwatch.cli import reset_password
from netwatch.db.migrate import LATEST
from netwatch.db.models import OAuthProvider, PendingLink, User
from netwatch.db.session import dispose_engine, init_db, session_scope
from tests.test_accounts import NEW_PASSWORD, finish, person, sso, subjects
from tests.test_review import change, fresh, link
from tests.test_web_security import PASSWORD, app, browser, login, user_id

__all__ = ["app", "sso"]

CONNECT = "/auth/oidc/connect"
OVER = "/login?error=sso_expired"


async def give(client, password=PASSWORD):
    return await client.post(CONNECT, data={"password": password})


async def names():
    async with session_scope() as session:
        return sorted((await session.scalars(select(User.username))).all())


async def pending():
    async with session_scope() as session:
        return list((await session.scalars(select(PendingLink))).all())


async def provider(app, **values):
    async with session_scope() as session:
        await session.execute(update(OAuthProvider).values(**values))
    await registry.reload(app.state.settings.secret_box)


async def signed_in_as(client):
    response = await client.get("/api/ui/session", headers={"Accept": "application/json"})
    return response.json()["user"]["username"] if response.is_success else ""


@pytest.mark.parametrize("auto_join", [True, False])
async def test_the_right_password_connects_and_later_sign_ins_just_work(app, sso, auto_join):
    await provider(app, auto_register=auto_join, default_admin=True)
    sso.username = "viewer"
    async with browser(app) as client:
        assert await finish(client) == CONNECT
        page = await client.get(CONNECT)
        assert "An account named <strong>viewer</strong> already exists" in page.text
        assert "Enter its password to connect it." in page.text
        assert page.headers["cache-control"] == "no-store"
        assert await signed_in_as(client) == ""
        assert await subjects("viewer") == {}

        token = client.cookies["netwatch_connect"]
        [row] = await pending()
        assert token not in str(vars(row))

        done = await give(client)
        assert (done.status_code, done.headers["location"]) == (303, "/")
        assert "netwatch_connect" not in client.cookies
        assert await signed_in_as(client) == "viewer"
    user = await person("viewer")
    [made] = user.connections
    assert (made.provider.name, made.issuer, made.subject) == (
        "home",
        "https://id.example.com",
        "s-1",
    )
    assert made.connected_at == made.last_used_at is not None
    assert not user.is_admin  # What a provider gives new people is not for existing ones.
    assert await pending() == []

    # By the subject from now on, so a new name at the provider does not matter.
    sso.username = "renamed"
    async with browser(app) as client:
        assert await finish(client) == "/"
        assert await signed_in_as(client) == "viewer"
    assert await names() == ["admin", "viewer"]


async def test_the_page_that_was_asked_for_opens_afterwards(app, sso):
    async with browser(app) as client:
        await client.get("/auth/oidc/login", params={"provider": "home", "next": "/history"})
        await client.get("/auth/oidc/callback?code=c&state=st")
        assert (await give(client)).headers["location"] == "/history"


async def test_a_wrong_password_connects_nothing_and_can_be_corrected(app, sso):
    async with browser(app) as client:
        await finish(client)
        for wrong, status in (("wrong", 401), ("", 400)):
            answer = await give(client, wrong)
            assert answer.status_code == status
            assert "Connect your account" in answer.text
            assert 'role="alert"' in answer.text
        assert await signed_in_as(client) == ""
        assert await subjects("admin") == {}
        assert (await give(client)).headers["location"] == "/"


async def test_guesses_share_the_limit_of_the_sign_in_form(app, sso, monkeypatch):
    checked = []
    real = guard.verify_password
    monkeypatch.setattr(guard, "verify_password", lambda *a: bool(checked.append(1)) or real(*a))
    async with browser(app) as client, browser(app) as owner:
        await login(owner, "admin")
        await owner.get("/api/ui/session")  # Marks this browser as known.
        checked.clear()
        await finish(client)
        half = ATTEMPTS_PER_ADDRESS // 2
        for _ in range(half):
            assert (await give(client, "wrong")).status_code == 401
        await finish(client)  # Starting again does not give new guesses.
        for _ in range(ATTEMPTS_PER_ADDRESS - half):
            assert (await give(client, "wrong")).status_code == 401
        assert (await give(client)).status_code == 429
        assert (await login(client, "admin")).status_code == 429
        assert len(checked) == ATTEMPTS_PER_ADDRESS
        assert await subjects("admin") == {}
        # The owner's own browser is not locked out by them.
        assert (await login(owner, "admin")).status_code == 303


async def test_it_expires(app, sso):
    async with browser(app) as client:
        await finish(client)
        old = datetime.now(UTC) - timedelta(minutes=10, seconds=1)
        async with session_scope() as session:
            await session.execute(update(PendingLink).values(created_at=old))
        assert (await client.get(CONNECT)).headers["location"] == OVER
        await finish(client)
        async with session_scope() as session:
            await session.execute(update(PendingLink).values(created_at=old))
        assert (await give(client)).headers["location"] == OVER
        assert await subjects("admin") == {}
        async with session_scope() as session:
            assert await purge(session) == 1
        assert await pending() == []


async def test_it_works_once(app, sso):
    async with browser(app) as client, browser(app) as again:
        await finish(client)
        token = client.cookies["netwatch_connect"]
        again.cookies.set("netwatch_connect", token, path=CONNECT)
        answers = await asyncio.gather(give(client), give(again))
        assert sorted(answer.headers["location"] for answer in answers) == ["/", OVER]
        again.cookies.set("netwatch_connect", token, path=CONNECT)
        assert (await give(again)).headers["location"] == OVER


async def test_only_the_browser_that_started_can_finish(app, sso):
    async with browser(app) as client, browser(app) as other:
        await finish(client)
        assert (await other.get(CONNECT)).headers["location"] == OVER
        assert (await give(other)).headers["location"] == OVER
        other.cookies.set("netwatch_connect", "guessed", path=CONNECT)
        assert (await give(other)).headers["location"] == OVER
        cross = {"Sec-Fetch-Site": "cross-site"}
        for path in (CONNECT, CONNECT + "/cancel"):
            answer = await client.post(path, data={"password": PASSWORD}, headers=cross)
            assert answer.status_code == 403
        assert (await give(client)).headers["location"] == "/"


async def test_cancel_forgets_it(app, sso):
    async with browser(app) as client:
        await finish(client)
        token = client.cookies["netwatch_connect"]
        assert (await client.post(CONNECT + "/cancel")).headers["location"] == "/login"
        assert await pending() == []
        client.cookies.set("netwatch_connect", token, path=CONNECT)
        assert (await give(client)).headers["location"] == OVER
        assert await subjects("admin") == {}


BLOCKED = {
    "sso_name_disabled": {"is_disabled": True},
    "sso_name_no_password": {"password_hash": ""},
    "sso_name_connected": {},
}


async def block(reason):
    if reason == "sso_name_connected":
        await link("viewer", "someone-else")
    else:
        await change("viewer", **BLOCKED[reason])


def plain(user):
    hidden = ("_sa_instance_state", "connections")
    return {key: value for key, value in vars(user).items() if key not in hidden}


@pytest.mark.parametrize("auto_join", [True, False])
@pytest.mark.parametrize("reason", BLOCKED)
async def test_an_account_that_cannot_be_connected_says_why(app, sso, reason, auto_join):
    await provider(app, auto_register=auto_join)
    sso.username = "viewer"
    await block(reason)
    before = plain(await person("viewer")), await subjects("viewer")
    async with browser(app) as client:
        assert await finish(client) == "/login?error=" + reason
        text = " ".join((await client.get("/login?error=" + reason)).text.split()).lower()
        assert "account with your username" in text
        assert "ask an administrator" in text
        assert await signed_in_as(client) == ""
    assert (plain(await person("viewer")), await subjects("viewer")) == before
    assert await names() == ["admin", "viewer"]
    assert await pending() == []


@pytest.mark.parametrize("change_to", [*BLOCKED, "reset", "admin reset", "provider off"])
async def test_what_ends_meanwhile_cannot_be_finished(app, sso, monkeypatch, change_to):
    sso.username = "viewer"
    async with browser(app) as client, browser(app) as admin:
        await finish(client)
        if change_to == "reset":
            monkeypatch.setattr("sys.stdin", io.StringIO(NEW_PASSWORD + "\n"))
            assert reset_password(app.state.settings, "viewer") == 0
        elif change_to == "admin reset":
            await login(admin, "admin")
            where = f"/api/ui/admin/users/{await user_id('viewer')}"
            body = {"username": "viewer", "password": NEW_PASSWORD, "current_password": PASSWORD}
            assert (await admin.put(where, json=body)).is_success
            assert await pending() == []
        elif change_to == "provider off":
            await provider(app, enabled=False)
        else:
            await block(change_to)
        for password in (PASSWORD, NEW_PASSWORD):
            assert (await give(client, password)).headers["location"] == OVER
        assert await signed_in_as(client) == ""
    assert (await subjects("viewer")).get("home") != "s-1"


async def test_a_change_while_the_password_is_checked_counts(app, sso, monkeypatch):
    real = guard.check_password

    async def slow(*args):
        right = await real(*args)
        await change("admin", is_disabled=True)
        return right

    monkeypatch.setattr(guard, "check_password", slow)
    async with browser(app) as client:
        await finish(client)
        assert (await give(client)).headers["location"] == OVER
        assert await signed_in_as(client) == ""
    assert await subjects("admin") == {}


async def test_one_person_is_connected_to_one_account(app, sso):
    async with browser(app) as one, browser(app) as two:
        await finish(one)
        sso.username = "viewer"
        await finish(two)
        assert (await give(one)).headers["location"] == OVER  # Only the last one counts.
        async with session_scope() as session:
            [row] = (await session.scalars(select(PendingLink))).all()
            row.subject = "s-2"
        await link("admin", "s-2")
        assert (await give(two)).headers["location"] == OVER
    assert await subjects("viewer") == {}


@pytest.mark.parametrize("auto_join", [True, False])
@pytest.mark.parametrize(
    ("stored", "theirs"),
    [
        ("viewer", "VIEWER"),
        ("viewer", " Viewer "),
        ("zoë-李", "Zoe\u0308-李"),
        ("viewer", "\uff56iewer"),
        ("o'neil <b>", "O'Neil <B>"),
        ("Viewer", "viewer"),
    ],
)
async def test_the_same_name_written_differently_is_the_same_name(
    app, sso, stored, theirs, auto_join
):
    await provider(app, auto_register=auto_join)
    await change("viewer", username=stored)
    sso.username = theirs
    async with browser(app) as client:
        assert await finish(client) == CONNECT
        text = (await client.get(CONNECT)).text
        assert "<b>" not in text.lower()
        assert (await give(client)).headers["location"] == "/"
        assert await signed_in_as(client) == stored
    assert await names() == sorted(["admin", stored])


async def test_hidden_characters_do_not_make_a_second_account(app, sso):
    await provider(app, auto_register=True)
    async with browser(app) as client:
        for name in ("vie\u200bwer", "viewer\0", "vie\u202ewer"):
            sso.username = name
            assert await finish(client) == "/login?error=sso_bad_name"
    assert await names() == ["admin", "viewer"]


async def test_a_new_name_still_joins_or_is_refused(app, sso):
    sso.username = "newcomer"
    async with browser(app) as client:
        await provider(app, auto_register=False)
        assert await finish(client) == "/login?error=sso_no_account"
        await provider(app, auto_register=True)
        assert await finish(client) == "/"
    assert await names() == ["admin", "newcomer", "viewer"]


@pytest.mark.parametrize("version", [0, 1, LATEST])
async def test_an_existing_database_gets_the_table(app, sso, version):
    path = app.state.settings.db_path
    await dispose_engine()
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE pending_links")
        conn.execute(f"PRAGMA user_version = {version}")
    conn.close()
    await init_db(fresh(app))
    async with browser(app) as client:
        assert await finish(client) == CONNECT
        assert (await give(client)).headers["location"] == "/"
    assert await names() == ["admin", "viewer"]
