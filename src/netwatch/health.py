"""What each integration last reported, for the badges in Settings."""

from __future__ import annotations

import httpx

_errors: dict[str, str] = {}


def failed(name: str, reason: str) -> None:
    _errors[name] = reason or "The connection failed."


def ok(name: str) -> None:
    _errors.pop(name, None)


def error(name: str) -> str:
    return _errors.get(name, "")


def describe(exc: BaseException) -> str:
    """The actual reason, in one line, for someone fixing their settings."""
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        if code in (401, 403):
            return f"The server refused the sign-in details ({code})."
        return f"The server answered with an error ({code})."
    if isinstance(exc, httpx.TimeoutException | TimeoutError):
        return "The server did not answer in time."
    if isinstance(exc, httpx.UnsupportedProtocol):
        return "The address must start with http:// or https://."
    if "CERTIFICATE_VERIFY_FAILED" in str(exc):
        return "The server's certificate is not trusted. Turn off certificate checks or fix it."
    if isinstance(exc, httpx.ConnectError):
        return "Could not connect to that address. " + str(exc)
    return str(exc)[:300] or type(exc).__name__
