"""JSON endpoints for a person's own account (Settings -> Account, Your data)."""

from __future__ import annotations

from datetime import UTC
from typing import Any

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from netwatch.auth.access import keep_an_admin
from netwatch.auth.guard import confirm_password, csrf_token, current_user, remember_device
from netwatch.auth.names import clean_username
from netwatch.auth.oidc import registry as oidc_registry
from netwatch.auth.oidc_routes import begin, require_provider, set_state_cookie
from netwatch.auth.passwords import hash_password, in_turn
from netwatch.auth.sessions import revoke_all_for_user, revoke_session
from netwatch.config import Settings
from netwatch.db.models import Avatar, Policy, User
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.version import RELEASES_URL, VERSION
from netwatch.web.frontend import fields
from netwatch.web.pictures import picture_size

log = get_logger(__name__)

MAX_AVATAR_BYTES = 256 * 1024
# The page sends a square this wide. A small file can unpack to something enormous.
AVATAR_SIZE = 256
AVATAR_TYPES = {b"\xff\xd8\xff": "image/jpeg", b"\x89PNG": "image/png"}


class Profile(BaseModel):
    display_name: str = Field(default="", max_length=128)
    username: str
    email: str = ""
    current_password: str = ""


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


class Confirmation(BaseModel):
    current_password: str = ""


def new_username(value: str, current: str = "") -> str:
    """An older name that would be refused today can stay, so its account stays editable."""
    if current and value.strip().lower() == current:
        return current
    try:
        return clean_username(value)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


def clean_email(value: str) -> str:
    email = value.strip()
    if email and (len(email) > 255 or " " in email or not all(email.partition("@"))):
        raise HTTPException(400, "Enter a full email address, or leave it empty.")
    return email


async def checked_hash(password: str) -> str:
    try:
        return await in_turn(hash_password, password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


async def load_user(session: AsyncSession, user_id: int) -> User:
    user = await session.get(User, user_id)
    if user is None:
        raise HTTPException(404, "That person no longer has an account.")
    return user


async def save_unique(session: AsyncSession) -> None:
    try:
        await session.flush()
    except IntegrityError as exc:
        raise HTTPException(409, "That username is taken.") from exc


async def avatar_urls(session: AsyncSession) -> dict[int, str]:
    rows = await session.execute(select(Avatar.user_id, Avatar.updated_at))
    return {user_id: f"/api/ui/avatar/{user_id}?v={at.timestamp():.0f}" for user_id, at in rows}


def build_router(settings: Settings) -> APIRouter:
    router = APIRouter(prefix="/api/ui")

    @router.get("/session")
    async def session_info(request: Request, response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        user = current_user(request)
        if user.password_hash:
            remember_device(request, response, settings, user)
        expires = request.state.session.expires_at
        async with session_scope() as session:
            avatars = await avatar_urls(session)
            policies = await session.scalar(select(func.count(Policy.id)))
        return {
            "user": {
                "id": user.id,
                "username": user.username,
                "display_name": user.display_name,
                "email": user.email,
                "is_admin": user.is_admin,
                "has_password": bool(user.password_hash),
                "connections": connections_of(user),
                "avatar": avatars.get(user.id, ""),
            },
            "signed_in_until": expires.replace(tzinfo=expires.tzinfo or UTC),
            "idle_hours": settings.auth.session_idle_hours,
            "csrf": csrf_token(settings, request.state.token),
            "enforcement": settings.enforcement_enabled,
            "policies": policies,
            "providers": oidc_registry.list_public(),
            "version": VERSION,
            "releases_url": RELEASES_URL,
        }

    @router.put("/account/profile")
    async def save_profile(body: Profile, request: Request) -> dict[str, bool]:
        user = current_user(request)
        username = new_username(body.username, user.username)
        # An address from single sign-on may look odd. It can stay, so the name can still change.
        email = user.email if body.email.strip() == user.email else clean_email(body.email)
        if (username, email) != (user.username, user.email):
            await confirm_password(request, body.current_password)
        async with session_scope() as session:
            row = await load_user(session, user.id)
            row.display_name = body.display_name.strip()
            row.username, row.email = username, email
            await save_unique(session)
        if username != user.username:
            log.info("auth.username.changed", old=user.username, new=username)
        if email != user.email or body.display_name.strip() != user.display_name:
            log.info("auth.profile.changed", username=username)
        return {"ok": True}

    @router.put("/account/password")
    async def save_password(body: PasswordChange, request: Request) -> dict[str, bool]:
        user = current_user(request)
        await confirm_password(request, body.current_password)
        new_hash = await checked_hash(body.new_password)
        async with session_scope() as session:
            (await load_user(session, user.id)).password_hash = new_hash
            await revoke_all_for_user(session, user.id, except_token=request.state.token)
        log.info("auth.password.changed", username=user.username)
        return {"ok": True}

    @router.get("/avatar/{user_id}")
    async def avatar(user_id: int) -> Response:
        async with session_scope() as session:
            row = await session.get(Avatar, user_id)
        if row is None:
            raise HTTPException(404, "No picture")
        return Response(
            row.data,
            media_type=row.media_type,
            headers={
                "Cache-Control": "private, max-age=31536000, immutable",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @router.put("/account/avatar")
    async def save_avatar(request: Request) -> dict[str, bool]:
        data = b""
        async for chunk in request.stream():
            data += chunk
            if len(data) > MAX_AVATAR_BYTES:
                raise HTTPException(413, "That picture is too large.")
        media_type = next(
            (kind for magic, kind in AVATAR_TYPES.items() if data[:4][: len(magic)] == magic), ""
        )
        if not media_type:
            raise HTTPException(400, "Choose a JPEG or PNG picture.")
        size = picture_size(data)
        if size is None or not all(0 < side <= AVATAR_SIZE for side in size):
            raise HTTPException(
                400, f"The picture can be at most {AVATAR_SIZE} by {AVATAR_SIZE} pixels."
            )
        async with session_scope() as session:
            await session.merge(
                Avatar(user_id=current_user(request).id, media_type=media_type, data=data)
            )
        log.info("auth.picture.changed", username=current_user(request).username)
        return {"ok": True}

    @router.delete("/account/avatar")
    async def remove_avatar(request: Request) -> dict[str, bool]:
        async with session_scope() as session:
            row = await session.get(Avatar, current_user(request).id)
            if row is not None:
                await session.delete(row)
        log.info("auth.picture.removed", username=current_user(request).username)
        return {"ok": True}

    @router.post("/account/sso/{provider}")
    async def connect(provider: str, body: Confirmation, request: Request) -> Response:
        user = current_user(request)
        await confirm_password(request, body.current_password)
        found = require_provider(provider)
        try:
            url, state = await begin(
                request, settings, found, next_url="/settings/account", link_user_id=user.id
            )
        except Exception as exc:
            log.warning("oidc.connect.start_failed", provider=provider, error=repr(exc))
            raise HTTPException(502, "That sign-in service could not be reached.") from exc
        response = JSONResponse({"url": url})
        set_state_cookie(response, request, settings, state)
        return response

    @router.delete("/account/sso/{provider}")
    async def disconnect(provider: str, body: Confirmation, request: Request) -> dict[str, bool]:
        user = current_user(request)
        await confirm_password(request, body.current_password)
        async with session_scope() as session:
            row = await load_user(session, user.id)
            if not disconnect_from(row, provider):
                raise HTTPException(409, "You are not connected to that provider.")
        log.info("oidc.disconnected", username=user.username, provider=provider)
        return {"ok": True}

    @router.delete("/account")
    async def delete_account(body: Confirmation, request: Request) -> dict[str, bool]:
        user = current_user(request)
        await confirm_password(request, body.current_password)
        async with session_scope() as session:
            row = await load_user(session, user.id)
            await keep_an_admin(session, leaving=row)
            await revoke_all_for_user(session, row.id)
            await session.delete(row)
        log.info("auth.account.deleted", username=user.username)
        return {"ok": True}

    @router.post("/sign-out")
    async def sign_out(request: Request, response: Response) -> dict[str, bool]:
        async with session_scope() as session:
            await revoke_session(session, request.state.token)
        log.info("auth.sign_out", username=current_user(request).username)
        response.delete_cookie(settings.auth.cookie_name, path="/")
        return {"ok": True}

    return router


def connections_of(user: User) -> list[dict[str, Any]]:
    """The providers that sign this person in, for the table in Account and in Users."""
    return [
        fields(link.provider, "name display_name enabled")
        | fields(link, "connected_at last_used_at")
        for link in user.connections
        if link.provider.vouches_for(link)
    ]


def disconnect_from(user: User, provider: str) -> bool:
    """Remove this one connection and leave the others. False when there is none."""
    link = next((link for link in user.connections if link.provider.name == provider), None)
    if link is None:
        return False
    user.connections.remove(link)
    return True
