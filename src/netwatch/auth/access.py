"""Whether an account still has a way to sign in, and the rule about the last admin."""

from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from netwatch.auth.oidc import registry
from netwatch.db.models import User
from netwatch.db.session import session_scope
from netwatch.logging import get_logger

log = get_logger(__name__)


def has_a_way_in(user: User, *, without_provider: int | None = None) -> bool:
    """Has a password, or is connected to a provider that is switched on and usable."""
    return bool(user.password_hash) or any(
        link.provider_id != without_provider
        and registry.get(link.provider.name) is not None
        and link.provider.vouches_for(link)
        for link in user.connections
    )


def can_sign_in(user: User, *, without_provider: int | None = None) -> bool:
    return not user.is_disabled and has_a_way_in(user, without_provider=without_provider)


def keep_own_way_in(me: User, *, without_provider: int) -> None:
    """An administrator cannot remove or switch off the only provider they can use themselves."""
    if can_sign_in(me) and not can_sign_in(me, without_provider=without_provider):
        raise HTTPException(
            409,
            "This is your only way to sign in. Ask another administrator to set a password for "
            "you first.",
        )


async def keep_an_admin(
    session: AsyncSession, *, leaving: User | None = None, without_provider: int | None = None
) -> None:
    """Refuse a change after which no administrator could sign in."""
    admins = (await session.scalars(select(User).where(User.is_admin.is_(True)))).all()
    if leaving is not None and not leaving.is_admin:
        return
    if not any(
        can_sign_in(admin, without_provider=without_provider)
        for admin in admins
        if leaving is None or admin.id != leaving.id
    ):
        raise HTTPException(
            409,
            "No other administrator could sign in after this. Give an administrator a "
            "password first."
            if leaving is None
            else "This is the only administrator who can sign in. Make someone else an "
            "administrator, with a password, first.",
        )


async def report_locked_out() -> None:
    """Earlier versions also let people in by matching name or email. Say who that affects."""
    async with session_scope() as session:
        users = (await session.scalars(select(User).where(User.is_disabled.is_(False)))).all()
    names = [user.username for user in users if not can_sign_in(user)]
    if names:
        log.warning(
            "auth.accounts.no_way_in",
            usernames=", ".join(names),
            help="They have no password and no working single sign-on. Set a password in "
            "Admin, Users, or run: netwatch reset-password NAME",
        )
