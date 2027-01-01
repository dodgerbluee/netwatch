"""Who is connected to which provider, and connecting an account that exists already.

Someone the provider vouches for may have the name of an account here. That proves nothing
about the account, so they are asked for its password once. Until then the verified identity
waits here, tied by a cookie to the browser that brought it.
"""

from __future__ import annotations

import secrets
import unicodedata
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from netwatch.auth.oidc import registry
from netwatch.auth.oidc.providers import OIDCIdentity
from netwatch.auth.sessions import token_hash
from netwatch.db.models import OAuthProvider, OAuthState, PendingLink, SsoConnection, User

CONNECT_COOKIE = "netwatch_connect"
CONNECT_PATH = "/auth/oidc/connect"
CONNECT_TTL = timedelta(minutes=10)


def name_key(name: str) -> str:
    """Equal for names that differ only in case, outer spaces or how letters are encoded."""
    return unicodedata.normalize("NFKC", name.strip()).casefold()


async def account_named(session: AsyncSession, name: str) -> User | None:
    names = (await session.execute(select(User.id, User.username))).all()
    # An exact match first: older versions may have stored two names that look the same.
    same = sorted(
        (row.username != name, row.id) for row in names if name_key(row.username) == name_key(name)
    )
    return await session.get(User, same[0][1]) if same else None


async def owner_of(
    session: AsyncSession, provider_id: int, issuer: str, subject: str
) -> User | None:
    """The account this person at this provider is connected to."""
    user: User | None = await session.scalar(
        select(User)
        .join(SsoConnection)
        .where(
            SsoConnection.provider_id == provider_id,
            SsoConnection.subject == subject,
            SsoConnection.issuer.in_(("", issuer)),
        )
        # One from before issuers were recorded counts only when there is no exact one.
        .order_by(SsoConnection.issuer == "")
        .limit(1)
    )
    return user


def connection_to(user: User, provider_id: int) -> SsoConnection | None:
    return next((link for link in user.connections if link.provider_id == provider_id), None)


def attach(user: User, provider: OAuthProvider, issuer: str, subject: str) -> SsoConnection:
    """Connect them. It replaces the connection this account had to the same provider."""
    link = connection_to(user, provider.id)
    if link is None:
        link = SsoConnection(provider_id=provider.id)
        user.connections.append(link)
    link.issuer, link.subject = issuer, subject
    link.connected_at, link.last_used_at = datetime.now(UTC), None
    return link


async def forget_provider(session: AsyncSession, provider: OAuthProvider) -> int:
    """Delete everyone's connection to it, and every sign-in or connection with it that is not
    finished yet. Returns the number of connections.
    """
    gone: Any = await session.execute(
        delete(SsoConnection).where(SsoConnection.provider_id == provider.id)
    )
    await session.execute(delete(PendingLink).where(PendingLink.provider_name == provider.name))
    await session.execute(delete(OAuthState).where(OAuthState.provider_name == provider.name))
    return int(gone.rowcount or 0)


def why_not(user: User, provider: OAuthProvider) -> str:
    """The sign-in page's code for an account that cannot be connected, or empty."""
    if user.is_disabled:
        return "sso_name_disabled"
    if not user.password_hash:
        return "sso_name_no_password"
    link = connection_to(user, provider.id)
    if link is not None and provider.vouches_for(link):
        return "sso_name_connected"
    return ""


async def hold(
    session: AsyncSession, provider: str, identity: OIDCIdentity, user: User, next_url: str
) -> str:
    """Keep the identity until the password is given. Returns the cookie's token."""
    await session.execute(
        delete(PendingLink).where(
            PendingLink.provider_name == provider,
            PendingLink.issuer == identity.issuer,
            PendingLink.subject == identity.subject,
        )
    )
    token = secrets.token_urlsafe(32)
    session.add(
        PendingLink(
            token=token_hash(token),
            user_id=user.id,
            password_mark=token_hash(user.password_hash),
            provider_name=provider,
            issuer=identity.issuer,
            subject=identity.subject,
            next_url=next_url,
        )
    )
    return token


async def waiting(
    session: AsyncSession, token: str
) -> tuple[PendingLink, User, OAuthProvider] | None:
    """What this browser may still finish, with the account and provider as they are now."""
    row = await session.get(PendingLink, token_hash(token)) if token else None
    if row is None:
        return None
    created = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=UTC)
    user = await session.get(User, row.user_id)
    provider = await session.scalar(
        select(OAuthProvider).where(OAuthProvider.name == row.provider_name)
    )
    if (
        datetime.now(UTC) - created > CONNECT_TTL
        or user is None
        or provider is None
        or why_not(user, provider)
        # A new password ends everything that was started before it.
        or row.password_mark != token_hash(user.password_hash)
        or registry.get(provider.name) is None
        or not provider.enabled
        or provider.issuer != row.issuer
    ):
        return None
    return row, user, provider


async def finish(session: AsyncSession, token: str) -> tuple[PendingLink, User] | None:
    """Connect the two, once. Call it only after the password was right."""
    # Writing first makes a second request at the same moment wait, and then find nothing.
    await session.execute(
        update(PendingLink)
        .where(PendingLink.token == token_hash(token))
        .values(token=PendingLink.token)
    )
    found = await waiting(session, token)
    if found is None:
        return None
    row, user, provider = found
    await session.delete(row)
    if await owner_of(session, provider.id, row.issuer, row.subject) is not None:
        return None  # Connected to another account in the meantime.
    link = attach(user, provider, row.issuer, row.subject)
    link.last_used_at = link.connected_at  # It also signs them in.
    return row, user


async def drop(session: AsyncSession, token: str) -> None:
    await session.execute(delete(PendingLink).where(PendingLink.token == token_hash(token)))


async def purge(session: AsyncSession) -> int:
    old = PendingLink.created_at < datetime.now(UTC) - CONNECT_TTL
    result = await session.execute(delete(PendingLink).where(old))
    return int(result.rowcount or 0)  # type: ignore[attr-defined]
