"""Where to send someone after they sign in."""

from __future__ import annotations


def safe_next(url: str) -> str:
    """Only allow same-site paths as post-login destinations."""
    if (
        not url.startswith("/")
        or len(url) > 2048
        or url.startswith("//")
        or "\\" in url
        or any(ord(char) < 32 for char in url)
    ):
        return "/"
    return url
