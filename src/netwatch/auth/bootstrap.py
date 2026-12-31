"""First-run cookie secret bootstrap.

Persists a random cookie-signing secret to `<data_dir>/.cookie_secret`
so sessions survive container restarts without requiring an env var.
"""

from __future__ import annotations

import contextlib
import os
import secrets
import tempfile
from pathlib import Path

from sqlalchemy import select

from netwatch.config import Settings
from netwatch.logging import get_logger
from netwatch.secretbox import MARKER

log = get_logger(__name__)


class KeyLostError(RuntimeError):
    """The key file is damaged, and starting anyway would lose saved passwords."""


async def ensure_cookie_secret(settings: Settings) -> None:
    if settings.auth.cookie_secret:
        return

    secret_path = settings.data_dir / ".cookie_secret"
    settings.data_dir.mkdir(parents=True, exist_ok=True)

    value = secret_path.read_text().strip() if secret_path.exists() else ""
    if not value:
        if secret_path.exists() and await _anything_encrypted():
            message = (
                f"{secret_path} is empty, so the saved passwords cannot be read. Restore that "
                "file from a backup. Without one, delete it and start again, then enter the "
                "passwords for UniFi, MQTT and other services once more."
            )
            log.error("auth.cookie_secret.empty", problem=message)
            raise KeyLostError(message)
        value = secrets.token_urlsafe(48)
        _write_whole(secret_path, value)
        log.info("auth.cookie_secret.generated", path=str(secret_path))

    settings.auth.cookie_secret = value


async def _anything_encrypted() -> bool:
    from netwatch.db.models import AppConfig, OAuthProvider
    from netwatch.db.session import session_scope

    async with session_scope() as session:
        values = [
            value
            for row in (await session.scalars(select(AppConfig))).all()
            for value in row.value.values()
        ]
        values += (await session.scalars(select(OAuthProvider.client_secret))).all()
    return any(isinstance(value, str) and value.startswith(MARKER) for value in values)


def _write_whole(path: Path, value: str) -> None:
    """Either the whole file appears or none of it, even if the power goes."""
    handle, name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)  # Mode 0600.
    try:
        with os.fdopen(handle, "w") as file:
            file.write(value)
            file.flush()
            os.fsync(file.fileno())
        Path(name).replace(path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    with contextlib.suppress(OSError):  # Some network shares cannot sync a folder.
        folder = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)
