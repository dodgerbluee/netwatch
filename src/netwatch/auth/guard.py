"""Who may make a request: sessions, cross-site checks and guess limits."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import time
from collections.abc import Awaitable, Callable
from datetime import timedelta
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import select

from netwatch.auth.passwords import verify_password
from netwatch.auth.sessions import get_active_session
from netwatch.config import AuthConfig, Settings
from netwatch.db.models import User
from netwatch.db.session import session_scope
from netwatch.logging import get_logger

log = get_logger(__name__)

# Paths that NEVER require auth. Everything else does.
PUBLIC_PATHS = {
    "/healthz",
    "/readyz",
    "/setup",
    "/login",
    "/logout",
    "/favicon.ico",
    "/auth/oidc/providers",
    "/auth/oidc/login",
    "/auth/oidc/callback",
    "/api/debug",
}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

ATTEMPTS_PER_ADDRESS = 12
ATTEMPTS_PER_ACCOUNT = 30


def idle_limit(auth: AuthConfig) -> timedelta | None:
    return timedelta(hours=auth.session_idle_hours) if auth.session_idle_hours else None


def csrf_token(settings: Settings, session_token: str) -> str:
    """Tied to one session, so it needs no storage of its own."""
    key = settings.auth.cookie_secret.encode()
    return hmac.new(key, b"csrf\0" + session_token.encode(), hashlib.sha256).hexdigest()


def _from_browser(request: Request) -> bool:
    return "origin" in request.headers or "sec-fetch-site" in request.headers


def _cross_site(request: Request, settings: Settings) -> bool:
    """Whether another site's page sent this request."""
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site:
        return fetch_site not in ("same-origin", "none")
    origin = request.headers.get("origin")
    if not origin:
        return False
    ours = {
        request.headers.get("host", ""),
        request.headers.get("x-forwarded-host", ""),
        urlsplit(settings.auth.external_url).netloc,
    }
    return urlsplit(origin).netloc not in ours


async def has_users() -> bool:
    async with session_scope() as session:
        return await session.scalar(select(User.id).limit(1)) is not None


def install(app: FastAPI, settings: Settings) -> None:
    """Block unauthenticated and cross-site access to every non-public path."""

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        path = request.url.path
        unsafe = request.method not in SAFE_METHODS
        public = path in PUBLIC_PATHS or path.startswith("/static/")

        if unsafe and _cross_site(request, settings):
            if request.headers.get("sec-fetch-site"):
                log.warning("auth.cross_site.refused", path=path)
                return JSONResponse({"detail": "That came from another site."}, status_code=403)
            # Old browsers on plain HTTP send only Origin, and a proxy that rewrites Host
            # makes that differ for honest requests. Signed-in requests still need the
            # CSRF token below; for sign-in, refusing would lock those people out.
            log.warning("auth.origin.mismatch", path=path, origin=request.headers.get("origin"))
        if public:
            return await call_next(request)

        token = request.cookies.get(settings.auth.cookie_name, "")
        found = None
        if token:
            async with session_scope() as session:
                found = await get_active_session(session, token, idle=idle_limit(settings.auth))
        if found is None:
            return await _refuse(request)

        # Only browsers can be tricked into sending someone's cookie, and browsers
        # always announce themselves on these methods. Scripts need no token.
        if (
            unsafe
            and _from_browser(request)
            and not hmac.compare_digest(
                request.headers.get("x-csrf-token", "").encode(),
                csrf_token(settings, token).encode(),
            )
        ):
            return JSONResponse(
                {"detail": "This page is out of date. Reload it and try again."}, status_code=403
            )
        request.state.session, request.state.user = found
        request.state.token = token
        return await call_next(request)


async def _refuse(request: Request) -> Response:
    path = request.url.path
    accept = request.headers.get("Accept", "")
    wants_html = "text/html" in accept or accept in ("", "*/*")
    if not await has_users():
        if path.startswith("/api/ui/"):
            return JSONResponse({"error": "setup required"}, status_code=401)
        return RedirectResponse("/setup", status_code=303)
    if wants_html:
        destination = path + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"/login?next={quote(destination, safe='/')}", status_code=303)
    return JSONResponse({"error": "login required"}, status_code=401)


def current_user(request: Request) -> User:
    user: User = request.state.user
    return user


def require_admin(request: Request) -> User:
    user = current_user(request)
    if not user.is_admin:
        raise HTTPException(403, "Only an administrator can do that.")
    return user


# ---------------------------------------------------------------------------
# Guess limits
# ---------------------------------------------------------------------------


class Limiter:
    """Counts password attempts per key within a minute."""

    def __init__(self) -> None:
        self._counts: dict[str, tuple[int, float]] = {}

    def allow(self, key: str, limit: int) -> bool:
        now = time.monotonic()
        self._counts = {k: v for k, v in self._counts.items() if v[1] > now}
        count, expires = self._counts.get(key, (0, now + 60))
        if count >= limit:
            return False
        self._counts[key] = (count + 1, expires)
        return True

    def give_back(self, key: str) -> None:
        if key in self._counts:
            count, expires = self._counts[key]
            self._counts[key] = (count - 1, expires)

    def reset(self) -> None:
        self._counts.clear()


limiter = Limiter()


def allow_attempt(request: Request, username: str) -> bool:
    """Limit guesses from one address, and guesses at one account from many."""
    return limiter.allow(
        "address " + client_address(request), ATTEMPTS_PER_ADDRESS
    ) and limiter.allow("account " + username, ATTEMPTS_PER_ACCOUNT)


def attempt_was_right(request: Request, username: str) -> None:
    """Only wrong passwords use up attempts, so a busy household is not slowed down."""
    limiter.give_back("address " + client_address(request))
    limiter.give_back("account " + username)


def client_address(request: Request) -> str:
    """Who is asking. Behind a reverse proxy the peer is always the proxy, which adds
    the real address to the right of X-Forwarded-For. Believed only from a private peer.
    """
    peer = request.client.host if request.client else ""
    try:
        address = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    if address.is_private or address.is_loopback:
        for hop in reversed(request.headers.get("x-forwarded-for", "").split(",")):
            try:
                address = ipaddress.ip_address(hop.strip())
            except ValueError:
                break
            if not address.is_private:
                break
    if address.version == 6:
        # One household usually holds a whole /64.
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


def confirm_password(request: Request, user: User, password: str) -> None:
    """Ask again before changing how someone signs in. SSO-only accounts have none to give."""
    if not user.password_hash:
        return
    if not allow_attempt(request, user.username):
        raise HTTPException(429, "Too many attempts. Wait a minute and try again.")
    if not verify_password(password, user.password_hash):
        raise HTTPException(400, "Your current password is not right.")
    attempt_was_right(request, user.username)
