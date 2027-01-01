"""Who may make a request: sessions, cross-site checks and guess limits."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import time
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import select
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from netwatch.auth.passwords import BusyError, in_turn, verify_password, waste_time
from netwatch.auth.sessions import get_active_session, token_hash
from netwatch.config import AuthConfig, Settings, proxy_networks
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
    "/auth/oidc/connect",
    "/auth/oidc/connect/cancel",
    "/api/debug",
}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

ATTEMPTS_PER_ADDRESS = 12
ATTEMPTS_PER_ACCOUNT = 30
# Everyone behind a proxy that nobody has said to trust.
ATTEMPTS_PER_UNKNOWN_PROXY = 120
MAX_USERNAME = 64
# Sign-in forms are small. Anyone can send them, so nothing larger is read.
MAX_PUBLIC_BODY = 16 * 1024
DEVICE_COOKIE = "netwatch_device"
DEVICE_DAYS = 90
ASK_FOR_ONE = (
    "This account has no password, so Netwatch cannot check that it is you. Ask {} administrator "
    "to set one under Admin > Users. On the server, netwatch reset-password NAME does the same."
)


def idle_limit(auth: AuthConfig) -> timedelta:
    return timedelta(hours=auth.session_idle_hours)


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
        # An invite's link is as good as the invite, so it stays out of the log.
        shown = "/join/..." if path.startswith("/join/") else path
        unsafe = request.method not in SAFE_METHODS
        public = _is_public(path)
        _notice_proxy(request)

        if unsafe and _cross_site(request, settings):
            if request.headers.get("sec-fetch-site"):
                log.warning("auth.cross_site.refused", path=shown)
                return JSONResponse({"detail": "That came from another site."}, status_code=403)
            # Old browsers on plain HTTP send only Origin, and a proxy that rewrites Host
            # makes that differ for honest requests. Signed-in requests still need the
            # CSRF token below; for sign-in, refusing would lock those people out.
            log.warning("auth.origin.mismatch", path=shown, origin=request.headers.get("origin"))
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
            log.warning("auth.csrf.refused", path=path, by=found[1].id)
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
        log.warning(
            "auth.admin_only.refused",
            method=request.method,
            path=request.url.path,
            by=user.id,
        )
        raise HTTPException(403, "Only an administrator can do that.")
    return user


# ---------------------------------------------------------------------------
# Guess limits
# ---------------------------------------------------------------------------


class Limiter:
    """Counts password attempts per key within a minute.

    A fixed number of slots, chosen by a secret hash. Unlike a growing table, junk
    requests cannot use up memory, push out someone's count, or fill it and block everyone.
    """

    SLOTS = 16384

    def __init__(self) -> None:
        self._secret = secrets.token_bytes(16)
        self._slots: dict[int, tuple[int, float]] = {}

    def _slot(self, key: str) -> int:
        digest = hashlib.blake2b(key.encode(errors="replace"), key=self._secret, digest_size=8)
        return int.from_bytes(digest.digest()) % self.SLOTS

    def allow(self, key: str, limit: int) -> bool:
        now, slot = time.monotonic(), self._slot(key)
        count, expires = self._slots.get(slot, (0, 0.0))
        if expires <= now:
            count, expires = 0, now + 60
        if count >= limit:
            return False
        self._slots[slot] = (count + 1, expires)
        return True

    def give_back(self, key: str) -> None:
        slot = self._slot(key)
        count, expires = self._slots.get(slot, (0, 0.0))
        if count:
            self._slots[slot] = (count - 1, expires)

    def reset(self) -> None:
        self._slots.clear()


by_address, by_account, by_device = Limiter(), Limiter(), Limiter()


Counted = list[tuple[Limiter, str, int]]


def what_counts(request: Request, settings: Settings, username: str, user: User | None) -> Counted:
    """What a guess counts against.

    A browser that signed in to this account before has its own count, so a stranger who
    keeps guessing cannot lock its owner out. For the same reason, guesses from the
    internet and from the home network are counted apart.
    """
    if user is not None and (device := known_device(request, settings, user)):
        # Strangers cannot get such a mark, so they cannot use up this account's total.
        return [
            (by_device, device, ATTEMPTS_PER_ADDRESS),
            (by_account, f"known {user.id}", ATTEMPTS_PER_ACCOUNT),
        ]
    address, claimed = _who(request)
    try:
        near = "home" if ipaddress.ip_network(claimed or address).is_private else "internet"
    except ValueError:
        near = "internet"
    counted: Counted = [(by_account, f"{near} {username}", ATTEMPTS_PER_ACCOUNT)]
    if not claimed:
        return [(by_address, address, ATTEMPTS_PER_ADDRESS), *counted]
    # It may be a proxy, or someone who made the header up. Counting what it says keeps the
    # people behind a proxy apart, and the total stops someone who keeps changing it.
    return [
        (by_address, f"{claimed} through {address}", ATTEMPTS_PER_ADDRESS),
        (by_address, f"everyone through {address}", ATTEMPTS_PER_UNKNOWN_PROXY),
        *counted,
    ]


def allow_attempt(counted: Counted) -> bool:
    """Counts the guess before it is checked, so sending many at once does not help."""
    return all(limiter.allow(key, limit) for limiter, key, limit in counted)


def forget_attempt(counted: Counted) -> None:
    """Only wrong passwords use up attempts, so a busy household is not slowed down."""
    for limiter, key, _ in counted:
        limiter.give_back(key)


def _device_mark(settings: Settings, device: str, expires: str, user: User) -> str:
    """Signs the id, which nobody chooses, never the name. JSON keeps the parts apart.
    A new password has a new hash, which ends every older mark, and disconnecting single
    sign-on ends the marks given while it was connected, also when it is connected again.
    """
    key = settings.auth.cookie_secret.encode()
    parts: list[Any] = ["known device", device, expires, user.id, user.password_hash]
    for link in user.connections:
        # Connections from before dates were recorded have none.
        since = link.connected_at and link.connected_at.replace(tzinfo=None).isoformat()
        parts.append([link.provider_id, link.subject, since])
    signed = json.dumps(parts)
    return hmac.new(key, signed.encode(), hashlib.sha256).hexdigest()


def known_device(request: Request, settings: Settings, user: User) -> str:
    """The id of a browser that has signed in to this account, or an empty string."""
    device, _, rest = request.cookies.get(DEVICE_COOKIE, "").partition(".")
    expires, _, mark = rest.partition(".")
    ours = _device_mark(settings, device, expires, user)
    if not hmac.compare_digest(mark.encode(), ours.encode()) or int(expires) <= time.time():
        return ""
    return device


def remember_device(request: Request, response: Response, settings: Settings, user: User) -> None:
    """Grants nothing by itself: the password is still needed. Each visit renews it."""
    device = known_device(request, settings, user) or secrets.token_urlsafe(16)
    expires = str(int(time.time()) + DEVICE_DAYS * 86400)
    https = "https" in (request.url.scheme, request.headers.get("x-forwarded-proto", ""))
    response.set_cookie(
        DEVICE_COOKIE,
        f"{device}.{expires}.{_device_mark(settings, device, expires, user)}",
        max_age=DEVICE_DAYS * 86400,
        httponly=True,
        secure=settings.auth.cookie_secure or https,
        samesite="lax",
        path="/",
    )


Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _address(value: str) -> Address | None:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    return getattr(address, "ipv4_mapped", None) or address


def _group(address: Address) -> str:
    if address.version == 6:
        # One household usually holds a whole /64.
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return str(address)


def _who(request: Request) -> tuple[str, str]:
    """Who is asking, and who that one says it asks for when it is a proxy nobody has said
    to trust, or an empty string.

    Behind a reverse proxy the peer is always the proxy, which adds the address it saw to
    the right of X-Forwarded-For. Anyone can send that header, so it is believed only from
    the proxies named in Admin, and from this machine.
    """
    peer = request.client.host if request.client else ""
    address = _address(peer)
    if address is None:
        return peer, ""
    hops: list[Address] = []  # The nearest first.
    for value in reversed(request.headers.get("x-forwarded-for", "").split(",")):
        if (hop := _address(value)) is None:
            break
        hops.append(hop)
    auth: AuthConfig = request.app.state.settings.auth
    if _is_proxy(address, auth):
        for hop in hops:
            address = hop
            if not _is_proxy(hop, auth):
                break
        return _group(address), ""
    # The web server itself already reads the header of a proxy on this machine. The peer
    # is then the address in the header.
    if not hops or not address.is_private or address in hops:
        return _group(address), ""
    claimed = next((hop for hop in hops if not hop.is_private), hops[-1])
    return _group(address), _group(claimed)


def _is_proxy(address: Address, auth: AuthConfig) -> bool:
    try:
        return address.is_loopback or any(
            address in network for network in proxy_networks(auth.trusted_proxies)
        )
    except ValueError:
        return False


def client_address(request: Request) -> str:
    return _who(request)[0]


_unknown_proxies: set[str] = set()


def _notice_proxy(request: Request) -> None:
    """Says once which address to add, so that people behind a proxy are told apart."""
    if "x-forwarded-for" not in request.headers or len(_unknown_proxies) >= 20:
        return
    address, claimed = _who(request)
    if claimed and address not in _unknown_proxies:
        _unknown_proxies.add(address)
        log.warning(
            "auth.proxy.not_trusted",
            address=address,
            help=f"If {address} is your reverse proxy, add it in Admin, Sign-in, Sessions, under "
            "Trusted proxies. Until then everyone behind it shares one limit for wrong passwords.",
        )


async def confirm_password(request: Request, password: str) -> None:
    """Ask again before changing how anyone signs in, so a stolen session is not enough."""
    user = current_user(request)
    if not user.password_hash:
        raise HTTPException(409, ASK_FOR_ONE.format("another" if user.is_admin else "an"))
    if not password:
        raise HTTPException(400, "Enter your current password.")
    # Counted per session, so a stolen one cannot use up what the owner may try in theirs.
    session = token_hash(request.state.token)
    counted: Counted = [(by_device, f"signed in {session}", ATTEMPTS_PER_ADDRESS)]
    if not allow_attempt(counted):
        log.warning("auth.confirm.limited", path=request.url.path, by=user.id)
        raise HTTPException(429, "Too many attempts. Wait a minute and try again.")
    if not await check_password(counted, password, user.password_hash):
        log.warning("auth.confirm.failed", path=request.url.path, by=user.id)
        raise HTTPException(400, "Your current password is not right.")
    forget_attempt(counted)


async def check_password(counted: Counted, password: str, stored: str) -> bool:
    try:
        # Without a stored password, take as long as a real check would.
        if not stored:
            return await in_turn(waste_time, password)
        return await in_turn(verify_password, password, stored)
    except BusyError:
        forget_attempt(counted)  # Nothing was checked, so it was not a guess.
        raise


class SmallPublicBodies:
    """Refuses a large body on the pages that need no sign-in, before it is held in memory."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not _is_public(scope["path"]):
            await self.app(scope, receive, send)
            return
        length = dict(scope["headers"]).get(b"content-length", b"0")
        if not length.isdigit() or int(length) > MAX_PUBLIC_BODY:
            await JSONResponse({"detail": "That is too large."}, 413)(scope, receive, send)
            return
        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > MAX_PUBLIC_BODY:
                raise HTTPException(413, "That is too large.")
            return message

        await self.app(scope, counted, send)


def _is_public(path: str) -> bool:
    return path in PUBLIC_PATHS or path.startswith(("/static/", "/join/"))
