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

from netwatch.auth.guard import confirm_password, csrf_token, current_user
from netwatch.auth.oidc import registry as oidc_registry
from netwatch.auth.oidc_routes import begin, require_provider, set_state_cookie
from netwatch.auth.passwords import hash_password
from netwatch.auth.sessions import revoke_all_for_user, revoke_session
from netwatch.config import Settings
from netwatch.db.models import Avatar, User
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.version import RELEASES_URL, VERSION

log = get_logger(__name__)

MAX_AVATAR_BYTES = 256 * 1024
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


def clean_username(value: str) -> str:
    # Login lowercases what is typed, so stored names must be lowercase too.
    name = value.strip().lower()
    if not 2 <= len(name) <= 64:
        raise HTTPException(400, "Use a username of 2 to 64 characters.")
    return name


def clean_email(value: str) -> str:
    email = value.strip()
    if email and (len(email) > 255 or " " in email or not all(email.partition("@"))):
        raise HTTPException(400, "Enter a full email address, or leave it empty.")
    return email


def checked_hash(password: str) -> str:
    try:
        return hash_password(password)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


async def load_user(session: AsyncSession, user_id: int) -> User:
    user = await session.get(User, user_id)
    if user is None:
        raise HTTPException(404, "That person no longer has an account.")
    return user


async def keep_an_admin(session: AsyncSession, leaving: User) -> None:
    """Refuse to delete, disable or demote the last administrator who can sign in."""
    if not leaving.is_admin or leaving.is_disabled:
        return
    others = await session.scalar(
        select(func.count(User.id)).where(
            User.is_admin.is_(True), User.is_disabled.is_(False), User.id != leaving.id
        )
    )
    if not others:
        raise HTTPException(
            409, "This is the only administrator. Make someone else an administrator first."
        )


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
        expires = request.state.session.expires_at
        async with session_scope() as session:
            avatars = await avatar_urls(session)
        return {
            "user": {
                "id": user.id,
                "username": user.username,
                "display_name": user.display_name,
                "email": user.email,
                "is_admin": user.is_admin,
                "has_password": bool(user.password_hash),
                "sso": user.oidc_provider if user.oidc_subject else "",
                "avatar": avatars.get(user.id, ""),
            },
            "signed_in_until": expires.replace(tzinfo=expires.tzinfo or UTC),
            "idle_hours": settings.auth.session_idle_hours,
            "csrf": csrf_token(settings, request.state.token),
            "enforcement": settings.enforcement_enabled,
            "providers": oidc_registry.list_public(),
            "version": VERSION,
            "releases_url": RELEASES_URL,
        }

    @router.put("/account/profile")
    async def save_profile(body: Profile, request: Request) -> dict[str, bool]:
        user = current_user(request)
        username, email = clean_username(body.username), clean_email(body.email)
        if (username, email) != (user.username, user.email):
            confirm_password(request, user, body.current_password)
        async with session_scope() as session:
            row = await load_user(session, user.id)
            row.display_name = body.display_name.strip()
            row.username, row.email = username, email
            await save_unique(session)
        if username != user.username:
            log.info("auth.username.changed", old=user.username, new=username, by=user.id)
        return {"ok": True}

    @router.put("/account/password")
    async def save_password(body: PasswordChange, request: Request) -> dict[str, bool]:
        user = current_user(request)
        if not user.password_hash:
            raise HTTPException(
                400, "You sign in with single sign-on. Change your password at that service."
            )
        confirm_password(request, user, body.current_password)
        new_hash = checked_hash(body.new_password)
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
        async with session_scope() as session:
            await session.merge(
                Avatar(user_id=current_user(request).id, media_type=media_type, data=data)
            )
        return {"ok": True}

    @router.delete("/account/avatar")
    async def remove_avatar(request: Request) -> dict[str, bool]:
        async with session_scope() as session:
            row = await session.get(Avatar, current_user(request).id)
            if row is not None:
                await session.delete(row)
        return {"ok": True}

    @router.post("/account/sso/{provider}")
    async def connect(provider: str, body: Confirmation, request: Request) -> Response:
        user = current_user(request)
        confirm_password(request, user, body.current_password)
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

    @router.delete("/account/sso")
    async def disconnect(body: Confirmation, request: Request) -> dict[str, bool]:
        user = current_user(request)
        if not user.password_hash:
            raise HTTPException(409, "Single sign-on is the only way into this account.")
        confirm_password(request, user, body.current_password)
        async with session_scope() as session:
            forget_sso(await load_user(session, user.id))
        return {"ok": True}

    @router.delete("/account")
    async def delete_account(body: Confirmation, request: Request) -> dict[str, bool]:
        user = current_user(request)
        confirm_password(request, user, body.current_password)
        async with session_scope() as session:
            row = await load_user(session, user.id)
            await keep_an_admin(session, row)
            await session.delete(row)
        log.info("auth.account.deleted", username=user.username)
        return {"ok": True}

    @router.post("/sign-out")
    async def sign_out(request: Request, response: Response) -> dict[str, bool]:
        async with session_scope() as session:
            await revoke_session(session, request.state.token)
        response.delete_cookie(settings.auth.cookie_name, path="/")
        return {"ok": True}

    return router


def forget_sso(user: User) -> None:
    user.oidc_provider = user.oidc_issuer = user.oidc_subject = ""
