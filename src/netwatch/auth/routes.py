"""First-run setup, sign-in and sign-out pages."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from netwatch.auth import connect, guard
from netwatch.auth.deps import safe_next
from netwatch.auth.names import clean_username
from netwatch.auth.oidc import registry as oidc_registry
from netwatch.auth.passwords import (
    MIN_LENGTH,
    BusyError,
    hash_password,
    in_turn,
    needs_rehash,
    rehash,
)
from netwatch.auth.sessions import create_session, get_active_session, revoke_session, token_hash
from netwatch.config import Settings
from netwatch.db.models import Invite, User, UserSource
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.version import VERSION

log = get_logger(__name__)
first_account = asyncio.Lock()

# Codes the single sign-on callback may send back to this page.
SIGN_IN_ERRORS = {
    "sso_failed": "Single sign-on did not finish. Please try again.",
    "sso_expired": "That sign-in took too long. Please try again.",
    "sso_unavailable": "That sign-in service is switched off or cannot be reached.",
    "sso_bad_name": (
        "Your username at that service cannot be used here. Ask an administrator to add you."
    ),
    "sso_no_account": "There is no Netwatch account for you. Ask an administrator to add one.",
    "sso_not_connected": (
        "An account with your email exists under another username. If it is yours, sign in with "
        "its password and connect in Settings, Account. If not, ask an administrator."
    ),
    "sso_name_disabled": (
        "An account with your username exists, but it is disabled. Ask an administrator."
    ),
    "sso_name_connected": (
        "The account with your username is already connected to someone else at that service. Ask "
        "an administrator. If it is yours, you can also sign in with its password and disconnect "
        "that one in Settings, Account."
    ),
    "sso_name_no_password": (
        "An account with your username exists, but it has no password to connect it with, so ask "
        "an administrator to set one. On the server, netwatch reset-password NAME does the same."
    ),
    "disabled": "That account is disabled. Ask an administrator.",
}


def build_router(*, settings: Settings, templates: Jinja2Templates) -> APIRouter:
    router = APIRouter()

    def page(request: Request, name: str, status: int = 200, **context: object) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            name,
            {"min_length": MIN_LENGTH, "version": VERSION, "auth": settings.auth, **context},
            status_code=status,
            headers={"Cache-Control": "no-store"},
        )

    @router.get("/setup", response_class=HTMLResponse)
    async def setup_page(request: Request) -> Response:
        if await guard.has_users():
            return RedirectResponse("/login", status_code=303)
        return page(request, "setup.html")

    @router.post("/setup", response_class=HTMLResponse)
    async def setup_submit(
        request: Request,
        username: Annotated[str, Form()],
        password: Annotated[str, Form()],
        password_confirm: Annotated[str, Form()],
        display_name: Annotated[str, Form(max_length=128)] = "",
        plain_http: Annotated[bool, Form()] = False,
    ) -> Response:
        if await guard.has_users():
            return RedirectResponse("/login", status_code=303)

        def again(error: str, status: int = 400) -> Response:
            return page(
                request,
                "setup.html",
                status,
                error=error,
                username=username,
                display_name=display_name,
            )

        try:
            name = clean_username(username)
        except ValueError as exc:
            return again(str(exc))
        if password != password_confirm:
            return again("The passwords do not match.")
        try:
            password_hash = await in_turn(hash_password, password)
        except ValueError as exc:
            return again(str(exc))
        except BusyError as exc:
            return again(exc.detail, exc.status_code)

        # The first check was before the password was hashed, so someone else may have been quicker.
        async with first_account:
            if await guard.has_users():
                return RedirectResponse("/login", status_code=303)
            if plain_http and settings.auth.cookie_secure:
                # The browser would drop a Secure cookie here and sign-in could never work.
                settings.auth.cookie_secure = False
                await settings.save_section("auth", settings.auth.to_dict())
            async with session_scope() as session:
                user = User(
                    username=name,
                    display_name=(display_name or username).strip(),
                    source=UserSource.LOCAL,
                    password_hash=password_hash,
                    is_admin=True,
                )
                session.add(user)
                await session.flush()
                token = await start_session(session, request, user, settings)
        log.info("auth.setup.admin_created", username=name)
        response = RedirectResponse("/", status_code=303)
        set_session_cookie(response, request, token, settings)
        return response

    @router.get("/join/{token}", response_class=HTMLResponse)
    async def join_page(token: str, request: Request) -> Response:
        async with session_scope() as session:
            found = await session.scalar(_open_invite(select(Invite.id), token))
        if found is None:
            return page(request, "join.html", 404, gone=True)
        return page(request, "join.html")

    @router.post("/join/{token}", response_class=HTMLResponse)
    async def join_submit(
        token: str,
        request: Request,
        username: Annotated[str, Form()],
        password: Annotated[str, Form()],
        password_confirm: Annotated[str, Form()],
        display_name: Annotated[str, Form(max_length=128)] = "",
    ) -> Response:
        def again(error: str, status: int = 400) -> Response:
            return page(
                request,
                "join.html",
                status,
                error=error,
                username=username,
                display_name=display_name,
            )

        async with session_scope() as session:
            if await session.scalar(_open_invite(select(Invite.id), token)) is None:
                return page(request, "join.html", 404, gone=True)
        try:
            name = clean_username(username)
        except ValueError as exc:
            return again(str(exc))
        if password != password_confirm:
            return again("The passwords do not match.")
        try:
            password_hash = await in_turn(hash_password, password)
        except ValueError as exc:
            return again(str(exc))
        except BusyError as exc:
            return again(exc.detail, exc.status_code)
        try:
            async with session_scope() as session:
                # Taking the invite and adding the person happen together, so a link
                # makes one account even when it is sent twice at the same moment.
                is_admin = await session.scalar(
                    _open_invite(delete(Invite), token).returning(Invite.is_admin)
                )
                if is_admin is None:
                    return page(request, "join.html", 404, gone=True)
                user = User(
                    username=name,
                    display_name=display_name.strip(),
                    source=UserSource.LOCAL,
                    password_hash=password_hash,
                    is_admin=is_admin,
                )
                session.add(user)
                await session.flush()
                session_token = await start_session(session, request, user, settings)
        except IntegrityError:
            return again("That username is taken.")
        log.info("auth.invite.used", username=name, admin=is_admin)
        response = RedirectResponse("/", status_code=303)
        set_session_cookie(response, request, session_token, settings)
        return response

    @router.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request, next: str = "/", error: str = "") -> Response:
        if not await guard.has_users():
            return RedirectResponse("/setup", status_code=303)
        next = safe_next(next)
        token = request.cookies.get(settings.auth.cookie_name, "")
        if token:
            async with session_scope() as session:
                limit = guard.idle_limit(settings.auth)
                if await get_active_session(session, token, idle=limit):
                    return RedirectResponse(next, status_code=303)
        return page(
            request,
            "login.html",
            next=next,
            error=SIGN_IN_ERRORS.get(error, SIGN_IN_ERRORS["sso_failed"]) if error else "",
            providers=oidc_registry.list_public(),
        )

    @router.post("/login", response_class=HTMLResponse)
    async def login_submit(
        request: Request,
        username: Annotated[str, Form()],
        password: Annotated[str, Form()],
        next: Annotated[str, Form()] = "/",
        remember: Annotated[bool, Form()] = False,
    ) -> Response:
        if not await guard.has_users():
            return RedirectResponse("/setup", status_code=303)
        next = safe_next(next)
        name = username.strip().lower()

        def again(error: str, status: int) -> Response:
            return page(
                request,
                "login.html",
                status,
                next=next,
                error=error,
                username=username,
                providers=oidc_registry.list_public(),
            )

        if len(name) > guard.MAX_USERNAME:  # No account has one, so do not count or log it.
            username = ""
            return again("That username or password is not right.", 401)
        # Do not hold a database connection while waiting for a turn to check the password.
        who = select(User).where(User.username == name)
        async with session_scope() as session:
            user = await session.scalar(who)
        stored = user.password_hash if user else ""
        counted = guard.what_counts(request, settings, name, user)
        if not guard.allow_attempt(counted):
            log.warning("auth.login.limited", username=name, address=guard.client_address(request))
            return again("Too many attempts. Wait a minute and try again.", 429)
        try:
            right = await guard.check_password(counted, password, stored)
            stronger = await in_turn(rehash, password) if right and needs_rehash(stored) else ""
        except BusyError as exc:
            return again(exc.detail, exc.status_code)
        async with session_scope() as session:
            user = await session.scalar(who)
            # The account may have changed while the password was checked.
            if user is None or not right or user.is_disabled or user.password_hash != stored:
                log.warning("auth.login.failed", username=name)
                return again("That username or password is not right.", 401)
            guard.forget_attempt(counted)
            if stronger:
                user.password_hash = stronger
            token = await start_session(session, request, user, settings, remember=remember)
        log.info("auth.login.ok", username=name, remember=remember)
        response = RedirectResponse(next, status_code=303)
        set_session_cookie(response, request, token, settings, remember=remember)
        return response

    @router.get(connect.CONNECT_PATH, response_class=HTMLResponse)
    async def connect_page(request: Request) -> Response:
        async with session_scope() as session:
            found = await connect.waiting(session, request.cookies.get(connect.CONNECT_COOKIE, ""))
        if found is None:
            return connect_over("/login?error=sso_expired")
        return page(request, "connect.html", username=found[1].username)

    @router.post(connect.CONNECT_PATH, response_class=HTMLResponse)
    async def connect_submit(request: Request, password: Annotated[str, Form()] = "") -> Response:
        pending = request.cookies.get(connect.CONNECT_COOKIE, "")
        async with session_scope() as session:
            found = await connect.waiting(session, pending)
        if found is None:
            return connect_over("/login?error=sso_expired")
        name, stored = found[1].username, found[1].password_hash

        def again(error: str, status: int) -> Response:
            return page(request, "connect.html", status, error=error, username=name)

        if not password:
            return again("Enter the password.", 400)
        # The same counters as the sign-in form, so this is no second way to guess.
        counted = guard.what_counts(request, settings, name, found[1])
        if not guard.allow_attempt(counted):
            log.warning("oidc.connect.limited", username=name)
            return again("Too many attempts. Wait a minute and try again.", 429)
        try:
            right = await guard.check_password(counted, password, stored)
            stronger = await in_turn(rehash, password) if right and needs_rehash(stored) else ""
        except BusyError as exc:
            return again(exc.detail, exc.status_code)
        if not right:
            log.warning("oidc.connect.failed", username=name)
            return again("That password is not right.", 401)
        guard.forget_attempt(counted)
        async with session_scope() as session:
            # Looks again, because the account may have changed while the password was checked.
            done = await connect.finish(session, pending)
            if done is None:
                return connect_over("/login?error=sso_expired")
            row, user = done
            if stronger:
                user.password_hash = stronger
            token = await start_session(session, request, user, settings)
        log.info("oidc.connected", provider=row.provider_name, username=name)
        response = connect_over(row.next_url)
        set_session_cookie(response, request, token, settings)
        return response

    @router.post(connect.CONNECT_PATH + "/cancel")
    async def connect_cancel(request: Request) -> Response:
        async with session_scope() as session:
            await connect.drop(session, request.cookies.get(connect.CONNECT_COOKIE, ""))
        return connect_over("/login")

    @router.post("/logout")
    async def logout(request: Request) -> RedirectResponse:
        token = request.cookies.get(settings.auth.cookie_name, "")
        if token:
            async with session_scope() as session:
                await revoke_session(session, token)
            log.info("auth.sign_out")
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(settings.auth.cookie_name, path="/")
        return response

    return router


def connect_over(destination: str) -> RedirectResponse:
    response = RedirectResponse(destination, status_code=303)
    response.delete_cookie(connect.CONNECT_COOKIE, path=connect.CONNECT_PATH)
    return response


def _open_invite(statement: Any, token: str) -> Any:
    """An invite is only as good as its maker: they must still be an administrator."""
    makers = select(User.id).where(User.is_admin.is_(True), User.is_disabled.is_(False))
    return statement.where(
        Invite.token == token_hash(token),
        Invite.expires_at > datetime.now(UTC),
        Invite.created_by.in_(makers),
    )


async def start_session(
    session: AsyncSession,
    request: Request,
    user: User,
    settings: Settings,
    *,
    remember: bool = True,
) -> str:
    days = settings.auth.session_lifetime_days if remember else 1
    return await create_session(
        session,
        user=user,
        lifetime=timedelta(days=days),
        user_agent=request.headers.get("User-Agent", ""),
        ip=guard.client_address(request),
    )


def set_session_cookie(
    response: Response,
    request: Request,
    token: str,
    settings: Settings,
    *,
    remember: bool = True,
) -> None:
    https = "https" in (request.url.scheme, request.headers.get("x-forwarded-proto", ""))
    response.set_cookie(
        key=settings.auth.cookie_name,
        value=token,
        max_age=settings.auth.session_lifetime_days * 86400 if remember else None,
        httponly=True,
        secure=settings.auth.cookie_secure or https,
        samesite=settings.auth.cookie_samesite,  # type: ignore[arg-type]
        path="/",
    )


def set_private_cookie(
    response: Response,
    request: Request,
    settings: Settings,
    name: str,
    value: str,
    *,
    path: str,
    lasts: timedelta,
) -> None:
    """A short-lived secret for one part of the site. Lax, because providers redirect here."""
    https = "https" in (request.url.scheme, request.headers.get("x-forwarded-proto", ""))
    response.set_cookie(
        name,
        value,
        max_age=int(lasts.total_seconds()),
        httponly=True,
        secure=settings.auth.cookie_secure or https,
        samesite="lax",
        path=path,
    )
