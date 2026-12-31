"""First-run setup, sign-in and sign-out pages."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from netwatch.auth import guard
from netwatch.auth.deps import safe_next
from netwatch.auth.oidc import registry as oidc_registry
from netwatch.auth.passwords import (
    MIN_LENGTH,
    hash_password,
    needs_rehash,
    rehash,
    verify_password,
    waste_time,
)
from netwatch.auth.sessions import create_session, get_active_session, revoke_session
from netwatch.config import Settings
from netwatch.db.models import User, UserSource
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.version import VERSION

log = get_logger(__name__)

# Codes the single sign-on callback may send back to this page.
SIGN_IN_ERRORS = {
    "sso_failed": "Single sign-on did not finish. Please try again.",
    "sso_expired": "That sign-in took too long. Please try again.",
    "sso_unavailable": "That sign-in service is switched off or cannot be reached.",
    "sso_no_account": "There is no Netwatch account for you. Ask an administrator to add one.",
    "sso_not_connected": (
        "An account with that name or email already exists. Sign in with its password, "
        "then connect single sign-on in Settings, Account."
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

        def again(error: str) -> Response:
            return page(
                request,
                "setup.html",
                400,
                error=error,
                username=username,
                display_name=display_name,
            )

        name = username.strip().lower()
        if not 2 <= len(name) <= 64:
            return again("Use a username of 2 to 64 characters.")
        if password != password_confirm:
            return again("The passwords do not match.")
        try:
            password_hash = hash_password(password)
        except ValueError as exc:
            return again(str(exc))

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

        if not guard.allow_attempt(request, name):
            log.warning("auth.login.limited", username=name, address=guard.client_address(request))
            return again("Too many attempts. Wait a minute and try again.", 429)
        async with session_scope() as session:
            user = await session.scalar(select(User).where(User.username == name))
            if user is None or not user.password_hash:
                waste_time(password)
                right = False
            else:
                right = verify_password(password, user.password_hash) and not user.is_disabled
            if user is None or not right:
                log.warning("auth.login.failed", username=name)
                return again("That username or password is not right.", 401)
            guard.attempt_was_right(request, name)
            if needs_rehash(user.password_hash):
                user.password_hash = rehash(password)
            token = await start_session(session, request, user, settings, remember=remember)
        log.info("auth.login.ok", username=name, remember=remember)
        response = RedirectResponse(next, status_code=303)
        set_session_cookie(response, request, token, settings, remember=remember)
        return response

    @router.post("/logout")
    async def logout(request: Request) -> RedirectResponse:
        token = request.cookies.get(settings.auth.cookie_name, "")
        if token:
            async with session_scope() as session:
                await revoke_session(session, token)
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(settings.auth.cookie_name, path="/")
        return response

    return router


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
