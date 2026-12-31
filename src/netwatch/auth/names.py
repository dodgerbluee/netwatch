"""What a username may be. Every way to set one goes through here."""

from __future__ import annotations

import unicodedata


def clean_username(value: str) -> str:
    """Raises ValueError with a message for the person who typed it."""
    # Login lowercases what is typed, so stored names must be lowercase too.
    name = value.strip().lower()
    if not 2 <= len(name) <= 64:
        raise ValueError("Use a username of 2 to 64 characters.")
    # Control, invisible and unassigned characters: two names could look the same.
    if any(unicodedata.category(char) in ("Cc", "Cf", "Cs", "Cn", "Zl", "Zp") for char in name):
        raise ValueError("A username cannot contain invisible or control characters.")
    return name
