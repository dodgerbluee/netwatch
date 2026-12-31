"""In-memory provider registry.

Loaded from the DB at app startup. Admin CRUD calls `reload()` after
writing so the running process picks up the change without a restart.

Discovery is cached separately (see `discovery.py`); changing `issuer_url`
on an existing provider invalidates its discovery entry.
"""

from __future__ import annotations

import asyncio

from sqlalchemy import select, update

from netwatch.auth.oidc.discovery import invalidate_cache
from netwatch.auth.oidc.providers import BaseOIDCProvider, build_provider
from netwatch.db.models import OAuthProvider as OAuthProviderRow
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.secretbox import SecretBox

log = get_logger(__name__)


_providers: dict[str, BaseOIDCProvider] = {}
# The exact issuer of each, or the typed address until someone has signed in.
_issuers: dict[str, str] = {}
_lock = asyncio.Lock()


async def reload(box: SecretBox) -> None:
    """Re-read all enabled providers from the DB."""

    async with _lock:
        async with session_scope() as session:
            res = await session.execute(
                select(OAuthProviderRow).where(OAuthProviderRow.enabled.is_(True))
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
        _issuers.clear()
        _issuers.update(
            {row.name: row.issuer or row.issuer_url.rstrip("/") for row in rows if row.name in new}
        )
        log.info("oidc.providers.reloaded", count=len(_providers))


def get(name: str) -> BaseOIDCProvider | None:
    return _providers.get(name)


async def learn_issuer(name: str, issuer: str) -> None:
    """Keep the exact issuer a provider reported. It can differ from the typed address."""
    if _issuers.get(name) == issuer:
        return
    async with session_scope() as session:
        await session.execute(
            update(OAuthProviderRow).where(OAuthProviderRow.name == name).values(issuer=issuer)
        )
    if name in _providers:
        _issuers[name] = issuer


def recognises(*, name: str, issuer: str, subject: str, without: str = "") -> bool:
    """Whether a usable provider can vouch for this account, exactly as the callback finds it:
    by issuer, or by provider name for people connected before issuers were recorded.
    """
    return bool(subject) and any(
        _issuers[provider] == issuer if issuer else provider == name
        for provider in _providers
        if provider != without
    )


def list_public() -> list[dict[str, str]]:
    """Public-facing list used by the login page (no secrets)."""

    return [
        {"name": p.name, "display_name": p.display_name, "kind": p.kind.value}
        for p in _providers.values()
    ]


def count() -> int:
    return len(_providers)
