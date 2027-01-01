"""Several single sign-on providers, for the installation and for one person."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from types import SimpleNamespace

import pytest
import structlog
from sqlalchemy import func, select, text, update

from netwatch.auth import guard
from netwatch.auth.oidc import registry
from netwatch.auth.oidc.providers import AuthorizationStart, BaseOIDCProvider, OIDCIdentity
from netwatch.db import migrate
from netwatch.db.backup import restore_snapshot
from netwatch.db.models import OAuthProvider, OAuthState, PendingLink, SsoConnection
from netwatch.db.session import dispose_engine, init_db, session_scope
from tests.test_accounts import person, subjects
from tests.test_provider_check import add_provider
from tests.test_review import change, fresh, link
from tests.test_web_security import PASSWORD, app, browser, login, user_id

__all__ = ["app"]

HOME, WORK = "https://id.example.com", "https://work.example.com"
PROOF = {"current_password": PASSWORD}
ADMIN = "/api/ui/admin"
ACCOUNT = "/api/ui/account"


@pytest.fixture
async def two(app, monkeypatch):
    """Two providers that send the same subject. Each has its own state, and `who` is who it
    vouches for. `during` runs while Netwatch waits for its answer.
    """
    who = {
        name: OIDCIdentity(subject="s-1", username="newcomer", issuer=issuer)
        for name, issuer in (("home", HOME), ("work", WORK))
    }
    asked: list[str] = []

    async def nothing():
        pass

    fake = SimpleNamespace(who=who, asked=asked, during=nothing, ids={})

    async def begin(self, *, redirect_uri):
        return AuthorizationStart("https://x.example.com", f"st-{self.name}", "v", "n")

    async def identify(self, **_):
        asked.append(self.name)
        await fake.during()
        return who[self.name]

    async def is_issuer(self, name):
        return name == who[self.name].issuer

    monkeypatch.setattr(BaseOIDCProvider, "begin_authorization", begin)
    monkeypatch.setattr(BaseOIDCProvider, "identify", identify)
    monkeypatch.setattr(BaseOIDCProvider, "is_issuer", is_issuer)
    for name, issuer in (("home", HOME), ("work", WORK)):
        fake.ids[name] = await add_provider(app, name, issuer, auto_register=False)
    await registry.reload(app.state.settings.secret_box)
    yield fake
    registry._providers.clear()


async def come_back(client, provider, **more):
    params = {"code": "c", "state": f"st-{provider}"} | more
    return (await client.get("/auth/oidc/callback", params=params)).headers["location"]


async def enter(client, provider):
    await client.get("/auth/oidc/login", params={"provider": provider})
    return await come_back(client, provider)


async def connect(client, provider):
    assert (await client.post(f"{ACCOUNT}/sso/{provider}", json=PROOF)).is_success
    return await come_back(client, provider)


async def me(client):
    response = await client.get("/api/ui/session", headers={"Accept": "application/json"})
    return response.json()["user"] if response.is_success else None


async def count(model):
    async with session_scope() as session:
        return await session.scalar(select(func.count()).select_from(model))


async def providers(client):
    found = (await client.get(ADMIN + "/sign-in")).json()["providers"]
    return {row["name"]: row for row in found}


# ----- one person, several providers ---------------------------------------------


async def test_someone_connects_several_and_disconnects_one(app, two):
    async with browser(app) as client:
        await login(client, "viewer")
        assert (await me(client))["connections"] == []
        for name in ("home", "work"):
            assert await connect(client, name) == "/settings/account?sso=connected"
        rows = (await me(client))["connections"]
        assert [(r["name"], r["display_name"], r["enabled"]) for r in rows] == [
            ("home", "Home", True),
            ("work", "Work", True),
        ]
        assert all(row["connected_at"] and row["last_used_at"] is None for row in rows)
    async with browser(app) as client:
        for name in ("home", "work"):
            assert await enter(client, name) == "/"
            assert (await me(client))["username"] == "viewer"
        assert all(row["last_used_at"] for row in (await me(client))["connections"])
        assert (await client.request("DELETE", ACCOUNT + "/sso/home", json={})).status_code == 400
        assert (await client.request("DELETE", ACCOUNT + "/sso/home", json=PROOF)).is_success
        assert await subjects("viewer") == {"work": "s-1"}
        gone = await client.request("DELETE", ACCOUNT + "/sso/home", json=PROOF)
        assert gone.status_code == 409
    async with browser(app) as client:
        assert await enter(client, "work") == "/"
        assert await enter(client, "home") == "/login?error=sso_no_account"


async def test_connecting_the_same_provider_again_replaces_it(app, two):
    await link("viewer", "old")
    async with browser(app) as client:
        await login(client, "viewer")
        assert await connect(client, "home") == "/settings/account?sso=connected"
    assert await subjects("viewer") == {"home": "s-1"}


async def test_the_same_subject_at_two_providers_is_two_people(app, two):
    await link("admin")
    await link("viewer", provider="work", issuer=WORK)
    for provider, username in (("home", "admin"), ("work", "viewer")):
        async with browser(app) as client:
            assert await enter(client, provider) == "/"
            assert (await me(client))["username"] == username
    # One that is somebody else's here cannot be taken over from Settings.
    async with browser(app) as client:
        await login(client, "viewer")
        assert await connect(client, "home") == "/settings/account?sso=used"
    assert await subjects("viewer") == {"work": "s-1"}


async def test_two_providers_at_one_address_keep_their_own_connections(app, two):
    await add_provider(app, "second", HOME, auto_register=False)
    await registry.reload(app.state.settings.secret_box)
    two.who["second"] = two.who["home"]
    await link("viewer")
    async with browser(app) as client:
        assert await enter(client, "home") == "/"
    async with browser(app) as client:
        assert await enter(client, "second") == "/login?error=sso_no_account"


async def test_an_answer_finishes_only_what_its_own_provider_started(app, two):
    await link("admin", provider="work", issuer=WORK)
    async with browser(app) as client:
        await client.get("/auth/oidc/login", params={"provider": "home"})
        # The state of an attempt with one provider never leads to the other.
        assert await come_back(client, "work") == "/login?error=sso_expired"
        assert two.asked == []
        assert await come_back(client, "home", iss=WORK) == "/login?error=sso_failed"
        assert two.asked == []
        await client.get("/auth/oidc/login", params={"provider": "home"})
        assert await come_back(client, "home", iss=HOME) == "/login?error=sso_no_account"
        assert two.asked == ["home"]
        assert await me(client) is None


async def test_connect_your_account_works_beside_another_provider(app, two):
    await link("viewer", "s-9")
    two.who["work"].username = two.who["home"].username = "viewer"
    async with browser(app) as client:
        # Connected to someone else at this provider, so this person cannot be it.
        assert await enter(client, "home") == "/login?error=sso_name_connected"
        assert await enter(client, "work") == "/auth/oidc/connect"
        done = await client.post("/auth/oidc/connect", data={"password": PASSWORD})
        assert done.headers["location"] == "/"
    assert await subjects("viewer") == {"home": "s-9", "work": "s-1"}


async def test_the_sign_in_page_has_a_button_for_each_that_is_on(app, two):
    await add_provider(app, "asleep", enabled=False)
    await registry.reload(app.state.settings.secret_box)
    async with browser(app) as client:
        page = (await client.get("/login")).text
        assert page.index("Sign in with Home") < page.index("Sign in with Work")
        assert "Asleep" not in page


async def test_a_connection_from_another_address_is_not_one(app, two):
    await link("viewer", issuer="https://before.example.com")
    async with browser(app) as client:
        assert await enter(client, "home") == "/login?error=sso_no_account"
        await login(client, "viewer")
        assert (await me(client))["connections"] == []
        await login(client, "admin")
        assert (await providers(client))["home"]["connected"] == 0
        await login(client, "viewer")
        assert await connect(client, "home") == "/settings/account?sso=connected"
        assert len((await me(client))["connections"]) == 1


# ----- removing a provider ---------------------------------------------------------


async def test_removing_a_provider_deletes_every_trace_of_it(app, two):
    await link("viewer")
    await link("viewer", "s-5", "work", WORK)
    await link("admin", "s-2")
    async with browser(app) as admin, browser(app) as viewer, browser(app) as guest:
        await login(admin, "admin")
        assert await enter(viewer, "home") == "/"
        two.who["home"].subject, two.who["home"].username = "s-3", "viewer"
        async with session_scope() as session:
            for name, issuer in (("home", HOME), ("work", WORK)):
                session.add(
                    PendingLink(
                        token=name,
                        user_id=await user_id("viewer"),
                        password_mark="m",
                        provider_name=name,
                        issuer=issuer,
                        subject="s-4",
                    )
                )
        for client, name in ((guest, "home"), (viewer, "work")):
            await client.get("/auth/oidc/login", params={"provider": name})
        assert (await providers(admin))["home"]["connected"] == 2

        with structlog.testing.capture_logs() as logs:
            assert (await admin.delete(f"{ADMIN}/providers/{two.ids['home']}")).is_success
        [line] = [line for line in logs if line["event"] == "admin.provider.removed"]
        assert (line["provider"], line["connections_deleted"]) == ("home", 2)
        async with session_scope() as session:
            for model in (PendingLink, OAuthState):
                left = (await session.scalars(select(model.provider_name))).all()
                assert left == ["work"]
        assert await subjects("admin") == {}
        assert await subjects("viewer") == {"work": "s-5"}
        assert (await person("viewer")).password_hash
        assert (await me(viewer))["username"] == "viewer"  # Open sessions stay.

        # The same provider again, which even gets the same row number and name.
        new = {"display_name": "Home", "issuer_url": HOME, "client_id": "id", "client_secret": "x"}
        assert (await admin.post(ADMIN + "/providers", json=new | PROOF)).is_success
        assert (await providers(admin))["home"]["connected"] == 0
        assert await come_back(guest, "home") == "/login?error=sso_expired"
        two.who["home"].subject, two.who["home"].username = "s-1", "newcomer"
        assert await enter(guest, "home") == "/login?error=sso_no_account"


@pytest.mark.parametrize("again", [False, True])
@pytest.mark.parametrize("linking", [False, True])
async def test_removed_while_its_answer_is_on_the_way(app, two, again, linking):
    async with browser(app) as admin, browser(app) as client:
        await login(admin, "admin")

        async def remove():
            assert (await admin.delete(f"{ADMIN}/providers/{two.ids['home']}")).is_success
            if again:
                new = {"display_name": "Home", "issuer_url": HOME, "client_id": "id"}
                body = new | {"client_secret": "x", "auto_register": True} | PROOF
                assert (await admin.post(ADMIN + "/providers", json=body)).is_success

        two.during = remove
        if linking:
            await login(client, "viewer")
            assert await connect(client, "home") == "/settings/account?sso=failed"
        else:
            await link("viewer")
            assert await enter(client, "home") == "/login?error=sso_unavailable"
            assert await me(client) is None
    assert await count(SsoConnection) == 0


async def test_an_attempt_cannot_start_with_a_provider_that_just_went(app, two):
    async with session_scope() as session:
        await session.delete(await session.get(OAuthProvider, two.ids["home"]))
    async with browser(app) as client:
        response = await client.get("/auth/oidc/login", params={"provider": "home"})
        assert response.headers["location"] == "/login?error=sso_unavailable"
    assert await count(OAuthState) == 0


async def test_the_question_says_who_would_have_no_way_in(app, two):
    await link("admin", "s-2")
    await link("viewer")
    async with browser(app) as client:
        await login(client, "admin")

        async def numbers(name="home"):
            row = (await providers(client))[name]
            return row["connected"], row["only_way_in"]

        assert await numbers() == (2, 0)
        assert await numbers("work") == (0, 0)
        await change("viewer", password_hash="")
        assert await numbers() == (2, 1)
        await link("viewer", "s-5", "work", WORK)
        assert await numbers() == (2, 0)
        # One that is switched off is no way in.
        async with session_scope() as session:
            await session.execute(
                update(OAuthProvider).where(OAuthProvider.name == "work").values(enabled=False)
            )
        await registry.reload(app.state.settings.secret_box)
        assert await numbers() == (2, 1)
        # It does not block.
        assert (await client.delete(f"{ADMIN}/providers/{two.ids['home']}")).is_success


@pytest.mark.parametrize("way", ["remove", "off"])
async def test_an_admin_keeps_their_own_only_way_in(app, two, way):
    await change("viewer", is_admin=True)  # Another admin who could sign in does not help.
    await link("admin")
    where = f"{ADMIN}/providers/{two.ids['home']}"
    off = {"display_name": "Home", "issuer_url": HOME, "client_id": "id", "enabled": False}
    async with browser(app) as client:
        await login(client, "admin")
        await change("admin", password_hash="")

        async def act():
            return await (client.delete(where) if way == "remove" else client.put(where, json=off))

        refused = await act()
        assert refused.status_code == 409
        assert "your only way to sign in" in refused.json()["detail"]
        assert await subjects("admin") == {"home": "s-1"}
        await link("admin", "s-5", "work", WORK)
        assert (await act()).is_success


async def test_a_refused_removal_deletes_nothing(app, two):
    await link("viewer")
    await change("viewer", is_admin=True, password_hash="")
    async with browser(app) as client:
        await login(client, "admin")
        await change("admin", password_hash="")
        refused = await client.delete(f"{ADMIN}/providers/{two.ids['home']}")
        assert refused.status_code == 409
        assert "No other administrator" in refused.json()["detail"]
    assert await subjects("viewer") == {"home": "s-1"}
    assert await count(OAuthProvider) == 2


# ----- the admin's side -------------------------------------------------------------


async def test_an_admin_disconnects_one_provider_only(app, two):
    await link("viewer")
    await link("viewer", "s-5", "work", WORK)
    async with browser(app) as admin, browser(app) as viewer:
        await login(viewer, "viewer")
        await login(admin, "admin")
        rows = {u["username"]: u for u in (await admin.get(ADMIN + "/users")).json()}
        assert [c["name"] for c in rows["viewer"]["connections"]] == ["home", "work"]
        assert rows["admin"]["connections"] == []
        where = f"{ADMIN}/users/{await user_id('viewer')}/sso/"
        assert (await admin.delete(where + "home")).is_success
        assert (await admin.delete(where + "home")).status_code == 409
        assert (await admin.delete(where + "nothing")).status_code == 409
        assert await me(viewer) is None
    assert await subjects("viewer") == {"work": "s-5"}


async def test_known_browsers_end_with_any_connection_and_do_not_come_back(app, two):
    async with browser(app) as client:
        await login(client, "viewer")
        assert await connect(client, "home") and await connect(client, "work")
        await client.get("/api/ui/session")  # Marks this browser as known.
        request = SimpleNamespace(cookies=dict(client.cookies))

        async def known():
            return bool(guard.known_device(request, app.state.settings, await person("viewer")))

        assert await known()
        assert (await client.request("DELETE", ACCOUNT + "/sso/home", json=PROOF)).is_success
        assert not await known()
        assert await connect(client, "home")
        assert not await known()


async def test_two_providers_cannot_share_a_name(app, two):
    async with browser(app) as client:
        await login(client, "admin")
        new = {"issuer_url": HOME, "client_id": "two", "client_secret": "x"} | PROOF
        taken = await client.post(ADMIN + "/providers", json=new | {"display_name": " HOME "})
        assert taken.status_code == 409
        assert await count(OAuthProvider) == 2
        # The same address is fine, and a name that gives the same identifier gets another one.
        added = await client.post(ADMIN + "/providers", json=new | {"display_name": "Home!"})
        assert added.is_success
        assert list(await providers(client)) == ["home", "work", "home-2"]
        where = f"{ADMIN}/providers/{two.ids['work']}"
        body = {"issuer_url": WORK, "client_id": "id"}
        renamed = await client.put(where, json=body | {"display_name": "home"})
        assert renamed.status_code == 409
        assert (await client.put(where, json=body | {"display_name": "WORK"})).is_success


async def test_deleting_an_account_deletes_its_connections(app, two):
    await link("viewer")
    await link("viewer", "s-5", "work", WORK)
    await link("admin", "s-2")
    async with browser(app) as client:
        await login(client, "viewer")
        assert (await client.request("DELETE", ACCOUNT, json=PROOF)).is_success
    assert await count(SsoConnection) == 1


# ----- the upgrade --------------------------------------------------------------------

OLD = """
    DROP TABLE sso_connections;
    ALTER TABLE users ADD COLUMN oidc_provider VARCHAR(64) NOT NULL DEFAULT '';
    ALTER TABLE users ADD COLUMN oidc_subject VARCHAR(255) NOT NULL DEFAULT '';
    ALTER TABLE users ADD COLUMN oidc_issuer VARCHAR(512) NOT NULL DEFAULT '';
    CREATE INDEX ix_users_oidc_subject ON users (oidc_subject);
    DELETE FROM users;
    DELETE FROM oauth_providers;
    INSERT INTO oauth_providers (id, name, display_name, kind, client_id, client_secret,
        issuer_url, issuer, scopes, auto_register, default_admin, enabled, created_at, updated_at)
    VALUES
      (1, 'home', 'Home', 'authentik', 'id', 'x', 'https://id.example.com/', '', 'openid',
        0, 0, 1, '2026-01-01 00:00:00.000000', '2026-01-01 00:00:00.000000'),
      (2, 'typed', 'Typed', 'generic_oidc', 'id', 'x', 'https://typed.example.com',
        'https://real.example.com', 'openid', 0, 0, 1, '2026-01-01', '2026-01-01'),
      (3, 'twin', 'Twin', 'generic_oidc', 'id2', 'x', 'https://id.example.com', '', 'openid',
        0, 0, 0, '2026-01-01', '2026-01-01');
    PRAGMA user_version = 2;
"""
# What was recorded: provider, issuer, subject. Then the connections it becomes.
PEOPLE = {
    "exact": ("home", HOME, "s-1", {("home", HOME), ("twin", HOME)}),
    "no-issuer": ("home", "", "s-2", {("home", "")}),
    "learned": (
        "typed",
        "https://real.example.com",
        "s-1",
        {("typed", "https://real.example.com")},
    ),
    # The provider went and came back under another name. They can sign in today.
    "came-back": ("before", HOME, "s-3", {("home", HOME), ("twin", HOME)}),
    # Signed in before the provider's own issuer was recorded, and it differs from the address.
    "odd-issuer": ("home", "https://odd.example.com", "s-4", {("home", "https://odd.example.com")}),
    "gone": ("removed", "https://gone.example.com", "s-5", set()),
    "gone-same-name": ("typed", "https://gone.example.com", "s-6", set()),
    "gone-no-issuer": ("removed", "", "s-7", set()),
    "password": ("", "", "", set()),
}


def make_old(path):
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executescript(OLD)
        for name, (provider, issuer, subject, _) in PEOPLE.items():
            conn.execute(
                "INSERT INTO users (username, display_name, email, password_hash, source, is_admin,"
                " is_disabled, created_at, oidc_provider, oidc_issuer, oidc_subject)"
                " VALUES (?, '', '', '', 'oidc', 0, 0, '2026-01-01', ?, ?, ?)",
                (name, provider, issuer, subject),
            )


async def check_upgraded():
    async with session_scope() as session:
        columns = [row[1] for row in await session.execute(text("PRAGMA table_info(users)"))]
        assert not [name for name in columns if name.startswith("oidc")]
        assert await session.scalar(text("PRAGMA user_version")) == migrate.LATEST
    for name, (_, _, subject, expected) in PEOPLE.items():
        found = (await person(name)).connections
        assert {(one.provider.name, one.issuer) for one in found} == expected, name
        assert {one.subject for one in found} <= {subject}
        assert all(one.connected_at is one.last_used_at is None for one in found)


async def test_the_upgrade_keeps_every_connection_that_works(app, two):
    settings = app.state.settings
    await dispose_engine()
    make_old(settings.db_path)
    with structlog.testing.capture_logs() as logs:
        await init_db(fresh(app))
    assert [e["count"] for e in logs if e["event"] == "db.connections.deleted"] == [3]
    await check_upgraded()
    # A start that finds the step already done, and one that has to do it again.
    for version in (migrate.LATEST, 2, 0):
        await dispose_engine()
        with closing(sqlite3.connect(settings.db_path)) as conn:
            conn.execute(f"PRAGMA user_version = {version}")
        await init_db(fresh(app))
        await check_upgraded()

    for name, provider in (
        ("exact", "home"),
        ("no-issuer", "home"),
        ("learned", "typed"),
        ("came-back", "home"),
        ("odd-issuer", "home"),
    ):
        _, issuer, subject, _ = PEOPLE[name]
        two.who[provider] = OIDCIdentity(subject=subject, username="x", issuer=issuer or HOME)
        async with browser(app) as client:
            assert await enter(client, provider) == "/", name
            user = await me(client)
            assert user["username"] == name
            [row] = [row for row in user["connections"] if row["name"] == provider]
            assert row["connected_at"] is None
            assert row["last_used_at"] is not None


async def test_an_export_from_before_can_be_imported(app, tmp_path):
    await dispose_engine()
    settings = app.state.settings
    copy = tmp_path / "export.db"
    with closing(sqlite3.connect(settings.db_path)) as conn:
        conn.execute("VACUUM INTO ?", (str(copy),))
    make_old(copy)
    await init_db(settings)
    await restore_snapshot(settings, copy)
    await check_upgraded()
