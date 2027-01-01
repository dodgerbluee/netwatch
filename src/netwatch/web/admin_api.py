"""JSON endpoints for the installation itself (Admin, admins only)."""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from netwatch.auth.access import can_sign_in, has_a_way_in, keep_an_admin, keep_own_way_in
from netwatch.auth.connect import forget_provider, name_key
from netwatch.auth.guard import confirm_password, current_user, require_admin
from netwatch.auth.oidc import registry as oidc_registry
from netwatch.auth.oidc.discovery import invalidate_cache
from netwatch.auth.oidc.providers import GenericOIDCProvider
from netwatch.auth.oidc_routes import callback_url
from netwatch.auth.sessions import revoke_all_for_user, sign_out_everywhere, token_hash
from netwatch.config import (
    MAX_IDLE_HOURS,
    MAX_SESSION_DAYS,
    AuthConfig,
    Settings,
    proxy_networks,
)
from netwatch.db.migrate import stored_copies
from netwatch.db.models import (
    Invite,
    OAuthProvider,
    OAuthProviderKind,
    User,
    UserSource,
)
from netwatch.db.session import session_scope
from netwatch.logging import get_logger, recent_logs
from netwatch.web.account_api import (
    avatar_urls,
    checked_hash,
    clean_email,
    connections_of,
    disconnect_from,
    load_user,
    new_username,
    save_unique,
)
from netwatch.web.frontend import fields

log = get_logger(__name__)

INVITE_LIFETIME = timedelta(days=7)


class UserForm(BaseModel):
    display_name: str = Field(default="", max_length=128)
    username: str
    email: str = ""
    # On an existing account, empty keeps the password.
    password: str = ""
    is_admin: bool = False
    is_disabled: bool = False
    # The acting admin's own. Needed to make an admin or to reset someone's password.
    current_password: str = ""


class InviteForm(BaseModel):
    note: str = Field(default="", max_length=128)
    is_admin: bool = False
    current_password: str = ""


class SignInForm(BaseModel):
    session_lifetime_days: int = Field(ge=1, le=MAX_SESSION_DAYS)
    session_idle_hours: int = Field(ge=1, le=MAX_IDLE_HOURS)
    cookie_secure: bool
    cookie_samesite: Literal["lax", "strict"]
    external_url: str = Field(default="", max_length=512)
    # Left out, it stays as it is.
    trusted_proxies: str | None = Field(default=None, max_length=512)


class ProviderForm(BaseModel):
    display_name: str = Field(min_length=1, max_length=128)
    issuer_url: str = Field(max_length=512)
    client_id: str = Field(min_length=1, max_length=255)
    client_secret: str = ""
    scopes: str = "openid,profile,email"
    enabled: bool = True
    auto_register: bool = False
    default_admin: bool = False
    current_password: str = ""


class ProviderTest(BaseModel):
    """Settings to try. With an id, what is left out is as saved."""

    id: int | None = None
    issuer_url: str | None = None
    client_id: str | None = None
    client_secret: str = ""


def _address(value: str) -> str:
    address = value.strip()
    if not address.startswith(("http://", "https://")):
        raise HTTPException(400, "The address must start with http:// or https://.")
    return address


def build_router(settings: Settings) -> APIRouter:
    router = APIRouter(prefix="/api/ui/admin", dependencies=[Depends(require_admin)])

    # ----- users ---------------------------------------------------------

    @router.get("/users")
    async def users() -> list[dict[str, Any]]:
        async with session_scope() as session:
            rows = (await session.scalars(select(User).order_by(User.created_at))).all()
            avatars = await avatar_urls(session)
        return [
            fields(user, "id username display_name email is_admin is_disabled last_login_at")
            | {
                "has_password": bool(user.password_hash),
                "can_sign_in": user.is_disabled or can_sign_in(user),
                "connections": connections_of(user),
                "avatar": avatars.get(user.id, ""),
            }
            for user in rows
        ]

    @router.post("/users", status_code=201)
    async def add_user(body: UserForm, request: Request) -> dict[str, bool]:
        username, email = new_username(body.username), clean_email(body.email)
        if body.is_admin:
            await confirm_password(request, body.current_password)
        new_hash = await checked_hash(body.password)
        async with session_scope() as session:
            session.add(
                User(
                    username=username,
                    display_name=body.display_name.strip(),
                    email=email,
                    source=UserSource.LOCAL,
                    password_hash=new_hash,
                    is_admin=body.is_admin,
                )
            )
            await save_unique(session)
        log.info("admin.user.added", username=username, by=current_user(request).id)
        return {"ok": True}

    @router.put("/users/{user_id}")
    async def edit_user(user_id: int, body: UserForm, request: Request) -> dict[str, bool]:
        email = clean_email(body.email)
        mine = user_id == current_user(request).id
        async with session_scope() as session:
            user = await load_user(session, user_id)
        username = new_username(body.username, user.username)
        if mine and (body.password or (username, email) != (user.username, user.email)):
            raise HTTPException(
                400, "Change your own username, email and password in Settings, under Account."
            )
        confirmed = bool(body.password or (body.is_admin and not user.is_admin))
        if confirmed:
            await confirm_password(request, body.current_password)
        new_hash = await checked_hash(body.password) if body.password else ""
        async with session_scope() as session:
            user = await load_user(session, user_id)
            if body.is_admin and not user.is_admin and not confirmed:
                raise HTTPException(409, "Someone else just changed this person. Try again.")
            if user.is_admin and (body.is_disabled or not body.is_admin):
                await keep_an_admin(session, leaving=user)
            ends_sessions = bool(new_hash or body.is_disabled or body.is_admin != user.is_admin)
            user.username, user.email = username, email
            user.display_name = body.display_name.strip()
            user.is_admin, user.is_disabled = body.is_admin, body.is_disabled
            if new_hash:
                user.password_hash = new_hash
            await save_unique(session)
            if ends_sessions:
                await revoke_all_for_user(
                    session, user_id, except_token=request.state.token if mine else None
                )
        log.info("admin.user.changed", username=username, by=current_user(request).id)
        return {"ok": True}

    @router.delete("/users/{user_id}/sso/{provider}")
    async def disconnect_user(user_id: int, provider: str, request: Request) -> dict[str, bool]:
        me = current_user(request)
        if user_id == me.id:
            raise HTTPException(
                400, "Disconnect your own single sign-on in Settings, under Account."
            )
        async with session_scope() as session:
            user = await load_user(session, user_id)
            if not user.password_hash:
                raise HTTPException(409, "Set a password first, or they can't get in")
            if not disconnect_from(user, provider):
                raise HTTPException(409, "They are not connected to that provider.")
            await sign_out_everywhere(session, user.id)
        log.info("admin.user.sso_disconnected", username=user.username, provider=provider, by=me.id)
        return {"ok": True}

    @router.delete("/users/{user_id}")
    async def delete_user(user_id: int, request: Request) -> dict[str, bool]:
        async with session_scope() as session:
            user = await load_user(session, user_id)
            await keep_an_admin(session, leaving=user)
            await revoke_all_for_user(session, user.id)
            await session.delete(user)
        log.info("admin.user.deleted", username=user.username, by=current_user(request).id)
        return {"ok": True}

    # ----- sign-in ---------------------------------------------------------

    @router.get("/sign-in")
    async def sign_in(request: Request) -> dict[str, Any]:
        async with session_scope() as session:
            rows = (await session.scalars(select(OAuthProvider).order_by(OAuthProvider.id))).all()
            people = (await session.scalars(select(User).where(User.connections.any()))).all()
        auth = settings.auth
        return {
            "sessions": {
                "session_lifetime_days": auth.session_lifetime_days,
                "session_idle_hours": auth.session_idle_hours,
                "cookie_secure": auth.cookie_secure,
                "cookie_samesite": auth.cookie_samesite,
                "external_url": auth.external_url,
                "trusted_proxies": auth.trusted_proxies,
            },
            "callback_url": callback_url(request, settings),
            "providers": [
                fields(
                    row,
                    "id name display_name issuer_url client_id scopes enabled "
                    "auto_register default_admin",
                )
                | {"needs_secret": _unreadable(settings, row)}
                | _connected(row, people)
                for row in rows
            ],
        }

    @router.put("/sign-in")
    async def save_sign_in(body: SignInForm, request: Request) -> dict[str, bool]:
        external_url = _address(body.external_url).rstrip("/") if body.external_url.strip() else ""
        proxies = body.trusted_proxies
        if proxies is None:
            proxies = settings.auth.trusted_proxies
        try:
            proxies = ", ".join(
                str(network.network_address if network.num_addresses == 1 else network)
                for network in proxy_networks(proxies)
            )
        except ValueError as exc:
            raise HTTPException(
                400,
                "Enter the proxy's own address, such as 172.18.0.2. Separate several by commas.",
            ) from exc
        config = AuthConfig(
            cookie_name=settings.auth.cookie_name,
            **body.model_dump(exclude={"external_url", "trusted_proxies"}),
            external_url=external_url,
            trusted_proxies=proxies,
        )
        await settings.save_section("auth", config.to_dict())
        log.info(
            "admin.sessions.changed",
            by=current_user(request).id,
            days=config.session_lifetime_days,
            idle_hours=config.session_idle_hours,
            https_only=config.cookie_secure,
            external_url=config.external_url,
            trusted_proxies=config.trusted_proxies,
        )
        return {"ok": True}

    @router.post("/providers", status_code=201)
    async def add_provider(body: ProviderForm, request: Request) -> dict[str, bool]:
        if not body.client_secret:
            raise HTTPException(400, "Enter the client secret.")
        values = _provider_values(body)
        await confirm_password(request, body.current_password)
        async with session_scope() as session:
            taken = set((await session.scalars(select(OAuthProvider.name))).all())
            slug = re.sub(r"[^a-z0-9]+", "-", body.display_name.lower()).strip("-")[:56] or "sso"
            name, number = slug, 2
            while name in taken:
                name, number = f"{slug}-{number}", number + 1
            row = OAuthProvider(
                name=name,
                kind=OAuthProviderKind.GENERIC_OIDC,
                **values,
                client_secret=settings.secret_box.seal(body.client_secret),
            )
            session.add(row)
            await _only_one_named(session, row)
        log.info("admin.provider.added", provider=name, by=current_user(request).id)
        await oidc_registry.reload(settings.secret_box)
        return {"ok": True}

    @router.put("/providers/{provider_id}")
    async def edit_provider(
        provider_id: int, body: ProviderForm, request: Request
    ) -> dict[str, bool]:
        values = _provider_values(body)
        async with session_scope() as session:
            confirmed = _needs_proof(body, await _provider(session, provider_id))
        if confirmed:
            await confirm_password(request, body.current_password)
        async with session_scope() as session:
            row = await _provider(session, provider_id)
            if _needs_proof(body, row) and not confirmed:
                raise HTTPException(409, "Someone else just changed this provider. Try again.")
            moved, deleted = _moved(body, row), 0
            if moved and not body.client_secret:
                raise HTTPException(400, "The address changed, so enter the client secret again.")
            if not body.client_secret and _unreadable(settings, row):
                raise HTTPException(400, "The saved one can't be read any more. Enter it again.")
            if row.enabled and not body.enabled:
                await keep_an_admin(session, without_provider=row.id)
                keep_own_way_in(current_user(request), without_provider=row.id)
            renamed = name_key(row.display_name) != name_key(body.display_name)
            if body.client_secret:
                row.client_secret = settings.secret_box.seal(body.client_secret)
            for key, value in values.items():
                setattr(row, key, value)
            if renamed:
                await _only_one_named(session, row)
            if moved:
                # Another address may be another service, where the same subject is someone
                # else. Everyone connects again, with their password.
                row.issuer = ""
                deleted = await forget_provider(session, row)
        log.info(
            "admin.provider.changed",
            provider=row.name,
            enabled=body.enabled,
            new_address=moved,
            connections_deleted=deleted,
            by=current_user(request).id,
        )
        await oidc_registry.reload(settings.secret_box)
        return {"ok": True}

    @router.delete("/providers/{provider_id}")
    async def remove_provider(provider_id: int, request: Request) -> dict[str, bool]:
        me = current_user(request)
        async with session_scope() as session:
            row = await _provider(session, provider_id)
            keep_own_way_in(me, without_provider=row.id)
            # Deleting first makes anything else that changes accounts wait. A refusal below
            # undoes it. The same provider added again later starts with nobody connected.
            count = await forget_provider(session, row)
            await session.delete(row)
            await session.flush()
            await keep_an_admin(session, without_provider=row.id)
        await oidc_registry.reload(settings.secret_box)
        log.info("admin.provider.removed", provider=row.name, connections_deleted=count, by=me.id)
        return {"ok": True}

    @router.post("/providers/test")
    async def test_provider(body: ProviderTest, request: Request) -> dict[str, Any]:
        saved = None
        if body.id is not None:
            async with session_scope() as session:
                saved = await _provider(session, body.id)
        address, client_id, secret = body.issuer_url, body.client_id, body.client_secret
        if saved is not None:
            address = saved.issuer_url if address is None else address
            client_id = saved.client_id if client_id is None else client_id
        issuer, client_id = _address(address or ""), (client_id or "").strip()
        # The saved secret only goes where it was saved for, never to another address.
        if (
            not secret
            and saved is not None
            and _same_address(issuer, saved.issuer_url)
            and client_id == saved.client_id
        ):
            try:
                secret = settings.secret_box.open(saved.client_secret)
            except ValueError:
                return {
                    "works": False,
                    "reason": "The saved one can't be read any more. Enter it again.",
                }
        invalidate_cache(issuer)
        provider = GenericOIDCProvider(
            OAuthProvider(
                name="test",
                display_name="test",
                issuer_url=issuer,
                client_id=client_id,
                client_secret=secret,
            )
        )
        result = await provider.check(redirect_uri=callback_url(request, settings))
        return {"works": result.works, "reason": result.reason}

    # ----- copies made before upgrades and imports ----------------------------

    @router.get("/backups")
    async def backups() -> list[dict[str, Any]]:
        return [
            {
                "name": path.name,
                "size": found.st_size,
                "created_at": datetime.fromtimestamp(found.st_mtime, UTC),
            }
            for path, found in stored_copies(settings.db_path)
        ]

    @router.delete("/backups/{name}")
    async def delete_backup(name: str, request: Request) -> dict[str, bool]:
        # Only a name from the list, so the request cannot point anywhere else.
        path = next((p for p, _ in stored_copies(settings.db_path) if p.name == name), None)
        if path is None:
            raise HTTPException(404, "That copy was already deleted.")
        path.unlink(missing_ok=True)
        log.info("admin.backup.deleted", name=name, by=current_user(request).id)
        return {"ok": True}

    # ----- invites -------------------------------------------------------------

    @router.get("/invites")
    async def invites() -> list[dict[str, Any]]:
        async with session_scope() as session:
            await session.execute(delete(Invite).where(Invite.expires_at <= datetime.now(UTC)))
            rows = (
                await session.execute(
                    select(Invite, User)
                    .join(User, User.id == Invite.created_by)
                    .order_by(Invite.id)
                )
            ).all()
        return [
            fields(row, "id note is_admin expires_at")
            | {"created_by": maker.display_name or maker.username}
            for row, maker in rows
        ]

    @router.post("/invites", status_code=201)
    async def invite(body: InviteForm, request: Request) -> dict[str, str]:
        if body.is_admin:
            await confirm_password(request, body.current_password)
        token = secrets.token_urlsafe(32)
        async with session_scope() as session:
            session.add(
                Invite(
                    token=token_hash(token),
                    note=body.note.strip(),
                    is_admin=body.is_admin,
                    created_by=current_user(request).id,
                    expires_at=datetime.now(UTC) + INVITE_LIFETIME,
                )
            )
        log.info("admin.invite.created", admin=body.is_admin, by=current_user(request).id)
        # Shown once: only a hash is stored.
        base = settings.auth.external_url.rstrip("/") or str(request.base_url).rstrip("/")
        return {"url": f"{base}/join/{token}"}

    @router.delete("/invites/{invite_id}")
    async def revoke_invite(invite_id: int, request: Request) -> dict[str, bool]:
        async with session_scope() as session:
            await session.execute(delete(Invite).where(Invite.id == invite_id))
        log.info("admin.invite.cancelled", by=current_user(request).id)
        return {"ok": True}

    # ----- logs --------------------------------------------------------------

    @router.get("/logs")
    async def logs(
        level: Literal["debug", "warning", "error"] = "debug",
    ) -> list[dict[str, str]]:
        return recent_logs(level)

    return router


def _provider_values(body: ProviderForm) -> dict[str, Any]:
    return body.model_dump(exclude={"client_secret", "current_password"}) | {
        "display_name": body.display_name.strip(),
        "issuer_url": _address(body.issuer_url),
        "client_id": body.client_id.strip(),
        "scopes": body.scopes.strip() or "openid,profile,email",
    }


def _connected(row: OAuthProvider, people: Iterable[User]) -> dict[str, int]:
    """How many sign in with it, and how many of them have nothing else. For the question
    before it is removed.
    """
    theirs = [
        user
        for user in people
        if any(link.provider_id == row.id and row.vouches_for(link) for link in user.connections)
    ]
    stuck = [user for user in theirs if not has_a_way_in(user, without_provider=row.id)]
    return {"connected": len(theirs), "only_way_in": len(stuck)}


async def _only_one_named(session: AsyncSession, row: OAuthProvider) -> None:
    """Two buttons with the same name could not be told apart. Call it with the row added."""
    await session.flush()
    others = select(OAuthProvider.display_name).where(OAuthProvider.id != row.id)
    if name_key(row.display_name) in map(name_key, (await session.scalars(others)).all()):
        raise HTTPException(409, "Another provider has that name. Choose another.")


def _same_address(one: str, other: str) -> bool:
    return one.strip().rstrip("/") == other.strip().rstrip("/")


def _moved(body: ProviderForm, row: OAuthProvider) -> bool:
    return not _same_address(row.issuer_url, body.issuer_url)


def _needs_proof(body: ProviderForm, row: OAuthProvider) -> bool:
    """Whoever controls such a service can sign in as the people connected to it. A new name,
    other scopes or turning it off give nobody anything.
    """
    return (
        _moved(body, row)
        or body.client_id.strip() != row.client_id
        or bool(body.client_secret)
        or (body.enabled and not row.enabled)
        or body.default_admin != row.default_admin
        or (body.default_admin and body.auto_register != row.auto_register)
    )


def _unreadable(settings: Settings, row: OAuthProvider) -> bool:
    try:
        settings.secret_box.open(row.client_secret)
    except ValueError:
        return True
    return False


async def _provider(session: AsyncSession, provider_id: int) -> OAuthProvider:
    row: OAuthProvider | None = await session.get(OAuthProvider, provider_id)
    if row is None:
        raise HTTPException(404, "That sign-in service was already removed.")
    return row
