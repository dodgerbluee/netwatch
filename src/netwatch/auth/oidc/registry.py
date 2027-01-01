"""In-memory provider registry.

Loaded from the DB at app startup. Admin CRUD calls `reload()` after
writing so the running process picks up the change without a restart.

Discovery is cached separately (see `discovery.py`); changing `issuer_url`
on an existing provider invalidates its discovery entry.
"""

from __future__ import annotations

import asyncio

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from netwatch.auth.oidc.discovery import invalidate_cache
from netwatch.auth.oidc.providers import BaseOIDCProvider, build_provider
from netwatch.db.models import OAuthProvider as OAuthProviderRow
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.secretbox import SecretBox

log = get_logger(__name__)


_providers: dict[str, BaseOIDCProvider] = {}
_lock = asyncio.Lock()


async def reload(box: SecretBox) -> None:
    """Re-read all enabled providers from the DB."""

    async with _lock:
        async with session_scope() as session:
            res = await session.execute(
                select(OAuthProviderRow)
                .where(OAuthProviderRow.enabled.is_(True))
                .order_by(OAuthProviderRow.id)
            )
            rows = list(res.scalars().all())

        new: dict[str, BaseOIDCProvider] = {}
        for row in rows:
            try:
                row.client_secret = box.open(row.client_secret)
                new[row.name] = build_provider(row)
            except Exception as exc:
                log.warning("oidc.provider.invalid", name=row.name, error=repr(exc))

        # Invalidate discovery cache for any issuer that disappeared or changed.
        old_issuers = {p.issuer_url for p in _providers.values()}
        new_issuers = {p.issuer_url for p in new.values()}
        for stale in old_issuers - new_issuers:
            invalidate_cache(stale)

        _providers.clear()
        _providers.update(new)
        log.info("oidc.providers.reloaded", count=len(_providers))


def get(name: str) -> BaseOIDCProvider | None:
    return _providers.get(name)


async def claim(session: AsyncSession, provider: BaseOIDCProvider) -> OAuthProviderRow | None:
    """The provider's row, kept as it is until this transaction ends. None when it was removed,
    moved or switched off since `provider` was loaded, also if one like it was added again.
    """
    # Writing makes a removal at the same moment wait, or this find nothing.
    await session.execute(
        update(OAuthProviderRow)
        .where(OAuthProviderRow.id == provider.id)
        .values(updated_at=OAuthProviderRow.updated_at)
        .execution_options(synchronize_session=False)
    )
    row = await session.get(OAuthProviderRow, provider.id, populate_existing=True)
    if (
        row is None
        or not row.enabled
        # A later provider can get the same number and name.
        or (row.created_at, row.issuer_url) != (provider.created_at, provider.issuer_url)
    ):
        return None
    return row


def list_public() -> list[dict[str, str]]:
    """Public-facing list used by the login page (no secrets)."""

    return [
        {"name": p.name, "display_name": p.display_name, "kind": p.kind.value}
        for p in _providers.values()
    ]


def count() -> int:
    return len(_providers)
