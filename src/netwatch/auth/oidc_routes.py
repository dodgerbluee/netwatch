"""Single sign-on: start, callback, and connecting it to an existing account.

  GET  /auth/oidc/providers           list enabled providers
  GET  /auth/oidc/login               start authorize redirect (?provider=name&next=/)
  GET  /auth/oidc/callback            IdP returns here with ?code & ?state

An account belongs to a person at the provider by issuer and subject. A matching
email or username never connects them, because a provider may let anyone choose those.
With a matching username they can prove it with the password, see `connect`.
"""

from __future__ import annotations

import hmac
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from netwatch.auth import connect
from netwatch.auth.deps import safe_next
from netwatch.auth.names import clean_username
from netwatch.auth.oidc import registry as oidc_registry
from netwatch.auth.oidc.providers import BaseOIDCProvider, OIDCIdentity
from netwatch.auth.routes import set_private_cookie, set_session_cookie, start_session
from netwatch.config import Settings
from netwatch.db.models import OAuthState, User, UserSource
from netwatch.db.session import session_scope
from netwatch.logging import get_logger

log = get_logger(__name__)

OIDC_STATE_TTL = timedelta(minutes=10)
STATE_COOKIE = "netwatch_sso"


def _now() -> datetime:
    return datetime.now(UTC)


def callback_url(request: Request, settings: Settings) -> str:
    """The redirect_uri to register at the provider.

    Prefers the address set in Admin (needed behind a proxy); otherwise derives
    it from the incoming request scheme + host.
    """

    if settings.auth.external_url:
        return settings.auth.external_url.rstrip("/") + "/auth/oidc/callback"
    return str(request.url_for("oidc_callback"))


async def begin(
    request: Request,
    settings: Settings,
    provider: BaseOIDCProvider,
    *,
    next_url: str,
    link_user_id: int | None = None,
) -> tuple[str, str]:
    """Remember a new attempt. Returns the provider's address and the state."""
    redirect_uri = callback_url(request, settings)
    start = await provider.begin_authorization(redirect_uri=redirect_uri)
    async with session_scope() as session:
        session.add(
            OAuthState(
                state=start.state,
                provider_name=provider.name,
                code_verifier=start.code_verifier,
                nonce=start.nonce,
                redirect_uri=redirect_uri,
                next_url=safe_next(next_url),
                link_user_id=link_user_id,
            )
        )
    return start.url, start.state


def set_state_cookie(response: Response, request: Request, settings: Settings, state: str) -> None:
    """Tie the attempt to this browser, so nobody can finish it in someone else's."""
    set_private_cookie(
        response, request, settings, STATE_COOKIE, state, path="/auth/oidc", lasts=OIDC_STATE_TTL
    )


def build_router(*, settings: Settings) -> APIRouter:
    router = APIRouter()

    @router.get("/auth/oidc/providers")
    async def list_providers() -> JSONResponse:
        return JSONResponse({"providers": oidc_registry.list_public()})

    @router.get("/auth/oidc/login")
    async def oidc_login(request: Request, provider: str, next: str = "/") -> RedirectResponse:
        found = oidc_registry.get(provider)
        if found is None:
            return _back_to_login("sso_unavailable")
        try:
            url, state = await begin(request, settings, found, next_url=next)
        except Exception as exc:
            log.warning("oidc.login.start_failed", provider=provider, error=repr(exc))
            return _back_to_login("sso_unavailable")
        response = RedirectResponse(url, status_code=302)
        set_state_cookie(response, request, settings, state)
        return response

    @router.get("/auth/oidc/callback", name="oidc_callback")
    async def oidc_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        error_description: str | None = None,
    ) -> RedirectResponse:
        attempt = await _take_attempt(request, state)
        link_user_id = attempt.link_user_id if attempt else None

        def fail(reason: str) -> RedirectResponse:
            if link_user_id is not None:
                return RedirectResponse("/settings/account?sso=failed", status_code=303)
            return _back_to_login(reason)

        if error:
            log.warning("oidc.callback.refused", error=error, description=error_description)
            return fail("sso_failed")
        if attempt is None or not code:
            return fail("sso_expired")
        provider = oidc_registry.get(attempt.provider_name)
        if provider is None:
            return fail("sso_unavailable")
        try:
            identity = await provider.identify(
                code=code,
                redirect_uri=attempt.redirect_uri,
                code_verifier=attempt.code_verifier,
                nonce=attempt.nonce,
            )
        except Exception as exc:
            log.warning("oidc.callback.failed", provider=provider.name, error=repr(exc))
            return fail("sso_failed")

        next_url = attempt.next_url or "/"
        await oidc_registry.learn_issuer(provider.name, identity.issuer)
        async with session_scope() as session:
            user = await connect.owner_of(session, provider.name, identity.issuer, identity.subject)
            if link_user_id is not None:
                return await _connect(session, link_user_id, user, provider, identity)
            if user is None and (same := await connect.account_named(session, identity.username)):
                if reason := connect.why_not(same):
                    log.warning("oidc.connect.impossible", username=same.username, reason=reason)
                    return fail(reason)
                pending = await connect.hold(session, provider.name, identity, same, next_url)
                log.info("oidc.connect.asked", provider=provider.name, username=same.username)
                return _ask_for_password(request, settings, pending)
            if user is None:
                user, reason = await _join(session, provider, identity)
                if user is None:
                    return fail(reason)
            if user.is_disabled:
                return fail("disabled")
            user.oidc_issuer = identity.issuer
            if identity.email and not user.email:
                user.email = identity.email
            token = await start_session(session, request, user, settings)
            log.info("oidc.login.ok", provider=provider.name, username=user.username)
        response = RedirectResponse(next_url, status_code=303)
        response.delete_cookie(STATE_COOKIE, path="/auth/oidc")
        set_session_cookie(response, request, token, settings)
        return response

    return router


def _back_to_login(reason: str) -> RedirectResponse:
    return RedirectResponse("/login?error=" + reason, status_code=303)


def _ask_for_password(request: Request, settings: Settings, token: str) -> RedirectResponse:
    response = RedirectResponse(connect.CONNECT_PATH, status_code=303)
    response.delete_cookie(STATE_COOKIE, path="/auth/oidc")
    set_private_cookie(
        response,
        request,
        settings,
        connect.CONNECT_COOKIE,
        token,
        path=connect.CONNECT_PATH,
        lasts=connect.CONNECT_TTL,
    )
    return response


async def _take_attempt(request: Request, state: str | None) -> OAuthState | None:
    """Look up an attempt this browser started. It works once."""
    if not state or not hmac.compare_digest(
        request.cookies.get(STATE_COOKIE, "").encode(), state.encode()
    ):
        return None
    async with session_scope() as session:
        row = await session.get(OAuthState, state)
        if row is None:
            return None
        await session.delete(row)
    created = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=UTC)
    return row if _now() - created <= OIDC_STATE_TTL else None


async def _connect(
    session: AsyncSession,
    user_id: int,
    owner: User | None,
    provider: BaseOIDCProvider,
    identity: OIDCIdentity,
) -> RedirectResponse:
    if owner is not None and owner.id != user_id:
        return RedirectResponse("/settings/account?sso=used", status_code=303)
    user = await session.get(User, user_id)
    # Connecting needs a password, also when it was started before that was so.
    if user is None or user.is_disabled or not user.password_hash:
        return RedirectResponse("/settings/account?sso=failed", status_code=303)
    user.oidc_provider = provider.name
    user.oidc_issuer = identity.issuer
    user.oidc_subject = identity.subject
    log.info("oidc.connected", provider=provider.name, username=user.username)
    return RedirectResponse("/settings/account?sso=connected", status_code=303)


async def _join(
    session: AsyncSession, provider: BaseOIDCProvider, identity: OIDCIdentity
) -> tuple[User | None, str]:
    same_email = select(User.id).where(func.lower(User.email) == identity.email).limit(1)
    if identity.email and await session.scalar(same_email) is not None:
        log.warning("oidc.join.email_taken", username=identity.username)
        return None, "sso_not_connected"
    if not provider.auto_register:
        return None, "sso_no_account"
    try:
        username = clean_username(identity.username)
    except ValueError as exc:
        log.warning("oidc.join.bad_name", provider=provider.name, error=str(exc))
        return None, "sso_bad_name"
    user = User(
        username=username,
        display_name=identity.display_name,
        email=identity.email,
        source=UserSource.OIDC,
        oidc_provider=provider.name,
        oidc_issuer=identity.issuer,
        oidc_subject=identity.subject,
        is_admin=provider.default_admin,
    )
    session.add(user)
    await session.flush()
    log.info("oidc.user.joined", username=user.username)
    return user, ""


def require_provider(name: str) -> BaseOIDCProvider:
    provider = oidc_registry.get(name)
    if provider is None:
        raise HTTPException(404, "That sign-in service is switched off.")
    return provider


# ---------------------------------------------------------------------------
# Background: purge expired state rows
# ---------------------------------------------------------------------------


async def purge_expired_states() -> int:
    cutoff = _now() - OIDC_STATE_TTL
    async with session_scope() as session:
        result = await session.execute(delete(OAuthState).where(OAuthState.created_at < cutoff))
        return int(result.rowcount or 0) + await connect.purge(session)  # type: ignore[attr-defined]
