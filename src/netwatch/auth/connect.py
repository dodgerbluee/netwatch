"""Connecting single sign-on to an account that exists already.

Someone the provider vouches for may have the name of an account here. That proves nothing
about the account, so they are asked for its password once. Until then the verified identity
waits here, tied by a cookie to the browser that brought it.
"""

from __future__ import annotations

import secrets
import unicodedata
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from netwatch.auth.oidc import registry
from netwatch.auth.oidc.providers import OIDCIdentity
from netwatch.auth.sessions import token_hash
from netwatch.db.models import PendingLink, User

CONNECT_COOKIE = "netwatch_connect"
CONNECT_PATH = "/auth/oidc/connect"
CONNECT_TTL = timedelta(minutes=10)


def _key(name: str) -> str:
    """Equal for names that differ only in case, outer spaces or how letters are encoded."""
    return unicodedata.normalize("NFKC", name.strip()).casefold()


async def account_named(session: AsyncSession, name: str) -> User | None:
    names = (await session.execute(select(User.id, User.username))).all()
    # An exact match first: older versions may have stored two names that look the same.
    same = sorted(
        (row.username != name, row.id) for row in names if _key(row.username) == _key(name)
    )
    return await session.get(User, same[0][1]) if same else None


async def owner_of(session: AsyncSession, provider: str, issuer: str, subject: str) -> User | None:
    """The account this person is connected to."""
    user: User | None = await session.scalar(
        select(User).where(User.oidc_subject == subject, User.oidc_issuer == issuer)
    )
    if user is None:
        # Connected before issuers were recorded, or the provider has moved since.
        user = await session.scalar(
            select(User).where(
                User.oidc_subject == subject,
                User.oidc_issuer == "",
                User.oidc_provider == provider,
            )
        )
    return user


def why_not(user: User) -> str:
    """The sign-in page's code for an account that cannot be connected, or empty."""
    if user.is_disabled:
        return "sso_name_disabled"
    if not user.password_hash:
        return "sso_name_no_password"
    if user.oidc_subject:
        return "sso_name_connected"
    return ""


async def hold(
    session: AsyncSession, provider: str, identity: OIDCIdentity, user: User, next_url: str
) -> str:
    """Keep the identity until the password is given. Returns the cookie's token."""
    await session.execute(
        delete(PendingLink).where(
            PendingLink.issuer == identity.issuer, PendingLink.subject == identity.subject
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


async def waiting(session: AsyncSession, token: str) -> tuple[PendingLink, User] | None:
    """What this browser may still finish, and the account as it is now."""
    row = await session.get(PendingLink, token_hash(token)) if token else None
    if row is None:
        return None
    created = row.created_at if row.created_at.tzinfo else row.created_at.replace(tzinfo=UTC)
    user = await session.get(User, row.user_id)
    if (
        datetime.now(UTC) - created > CONNECT_TTL
        or user is None
        or why_not(user)
        # A new password ends everything that was started before it.
        or row.password_mark != token_hash(user.password_hash)
        or registry.get(row.provider_name) is None
        or not registry.recognises(name=row.provider_name, issuer=row.issuer, subject=row.subject)
    ):
        return None
    return row, user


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
    row, user = found
    await session.delete(row)
    if await owner_of(session, row.provider_name, row.issuer, row.subject) is not None:
        return None  # Connected to another account in the meantime.
    user.oidc_provider, user.oidc_issuer = row.provider_name, row.issuer
    user.oidc_subject = row.subject
    return row, user


async def drop(session: AsyncSession, token: str) -> None:
    await session.execute(delete(PendingLink).where(PendingLink.token == token_hash(token)))


async def purge(session: AsyncSession) -> int:
    old = PendingLink.created_at < datetime.now(UTC) - CONNECT_TTL
    result = await session.execute(delete(PendingLink).where(old))
    return int(result.rowcount or 0)  # type: ignore[attr-defined]
