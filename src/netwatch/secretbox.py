"""Encryption at rest for the passwords and keys Netwatch has to replay.

The key is derived from `<data_dir>/.cookie_secret`, which lives beside the
database but never inside it, so a copy of the database alone reveals nothing.
Values without the marker are plain text from an earlier version or an imported
snapshot; `init_db` encrypts those.
"""

from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

MARKER = "enc:v1:"


class SecretBox:
    def __init__(self, master: str) -> None:
        digest = hashlib.sha256(b"netwatch secrets\0" + master.encode()).digest()
        self._fernet = Fernet(base64.urlsafe_b64encode(digest))

    def seal(self, value: str) -> str:
        if not value or value.startswith(MARKER):
            return value
        return MARKER + self._fernet.encrypt(value.encode()).decode()

    def open(self, value: str) -> str:
        """Raises ValueError when the value was encrypted with another key."""
        if not value.startswith(MARKER):
            return value
        try:
            return self._fernet.decrypt(value.removeprefix(MARKER).encode()).decode()
        except InvalidToken as exc:
            raise ValueError("encrypted with a different key") from exc
