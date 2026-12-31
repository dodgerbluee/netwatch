"""Structured logging setup.

structlog provides JSON-friendly records and contextual binding ("with this
event's mac/ssid in scope, every nested log automatically includes them").
"""

from __future__ import annotations

import logging
import re
import sys
from collections import deque
from collections.abc import MutableMapping
from datetime import UTC, datetime
from typing import Any

import structlog

_configured = False

# Newest messages for Admin -> Logs. A restart empties it.
_buffer: deque[dict[str, str]] = deque(maxlen=1000)
_SECRET = re.compile(r"password|secret|token|cookie|api_?key|authorization", re.I)
_LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40, "critical": 50}


def _remember(_logger: Any, _method: str, event: MutableMapping[str, Any]) -> Any:
    detail = "\n".join(
        f"{key}: {'[hidden]' if _SECRET.search(key) else value}"
        for key, value in event.items()
        if key not in ("event", "level", "timestamp")
    )
    _buffer.append(
        {
            "time": str(event.get("timestamp", "")),
            "level": str(event.get("level", "info")),
            "message": str(event.get("event", "")),
            "detail": detail,
        }
    )
    return event


class _BufferHandler(logging.Handler):
    """Copies messages from uvicorn and other libraries into the buffer."""

    def emit(self, record: logging.LogRecord) -> None:
        detail = record.name
        if record.exc_info:
            detail += "\n" + logging.Formatter().formatException(record.exc_info)
        _buffer.append(
            {
                "time": datetime.fromtimestamp(record.created, UTC).isoformat(),
                "level": record.levelname.lower(),
                "message": record.getMessage(),
                "detail": detail,
            }
        )


def recent_logs(level: str = "debug", limit: int = 500) -> list[dict[str, str]]:
    """Messages at or above `level`, newest first."""
    least = _LEVELS[level]
    found = [entry for entry in reversed(_buffer) if _LEVELS.get(entry["level"], 20) >= least]
    return found[:limit]


def configure_logging(level: str = "INFO") -> None:
    """Configure structlog + stdlib logging in one place.

    Output is key=value in containers and pretty-printed when stderr is a tty.
    Guarded to run only once even if called multiple times.
    """

    global _configured
    if _configured:
        return
    _configured = True

    timestamper = structlog.processors.TimeStamper(fmt="iso", utc=True)

    shared_processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_log_level,
        timestamper,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
    ]

    shared_processors.append(_remember)

    if sys.stderr.isatty():
        renderer: Any = structlog.dev.ConsoleRenderer()
    else:
        renderer = structlog.dev.ConsoleRenderer(colors=False)

    structlog.configure(
        processors=[*shared_processors, renderer],
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, level.upper(), logging.INFO)
        ),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # Route stdlib logs (uvicorn, sqlalchemy) to stderr with minimal format.
    root = logging.getLogger()
    root.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(message)s"))
    root.addHandler(handler)
    root.addHandler(_BufferHandler())
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    # Quiet down chatty libs. These stay at WARNING even when netwatch itself
    # runs at DEBUG: aiosqlite logs every cursor operation, and the websockets
    # DEBUG stream dumps full handshake headers — including the UniFi session
    # cookie — into the container log.
    for noisy in (
        "uvicorn.access",
        "sqlalchemy",
        "sqlalchemy.engine.Engine",
        "aiosqlite",
        "websockets",
        "websockets.client",
        "websockets.protocol",
        "httpx",
        "httpcore",
    ):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    logger: structlog.stdlib.BoundLogger = structlog.get_logger(name)
    return logger
