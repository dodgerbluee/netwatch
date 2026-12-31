"""Application entrypoint.

Starts:
  - FastAPI HTTP server (web UI + JSON API + healthz)
  - UniFi event listener task (when configured)
  - MQTT publisher / subscriber task (when configured)

Each subsystem runs as a supervised asyncio task. If any of them crash,
the supervisor logs + retries with exponential backoff. The process only
exits on SIGTERM/SIGINT or repeated unrecoverable failures.
"""

from __future__ import annotations

import argparse
import asyncio
import signal
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from pydantic import ValidationError

from netwatch.config import Settings, get_settings
from netwatch.logging import configure_logging, get_logger
from netwatch.web.app import create_app

log = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    log.info("starting", version=app.version, data_dir=str(settings.data_dir))

    from netwatch.db.session import init_db
    from netwatch.supervisor import Supervisor

    await init_db(settings)
    supervisor = Supervisor(settings)
    await supervisor.start()
    app.state.supervisor = supervisor

    try:
        yield
    finally:
        log.info("shutting down")
        await supervisor.stop()


def create() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    return create_app(settings=settings, lifespan=lifespan)


def run() -> None:
    """`netwatch` serves; `netwatch reset-password NAME` lets an admin back in."""
    parser = argparse.ArgumentParser(prog="netwatch")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("serve", help="run the service (the default)")
    reset = commands.add_parser("reset-password", help="set a new password for someone")
    reset.add_argument("username")
    args = parser.parse_args()

    try:
        settings = get_settings()
    except ValidationError as exc:
        for error in exc.errors():
            name = "NETWATCH_" + "_".join(str(part) for part in error["loc"]).upper()
            print(f"{name}: {error['msg']}", file=sys.stderr)
        raise SystemExit(2) from None
    if args.command == "reset-password":
        from netwatch.cli import reset_password

        raise SystemExit(reset_password(settings, args.username))
    serve(settings)


def serve(settings: Settings) -> None:
    configure_logging(settings.log_level)

    config = uvicorn.Config(
        "netwatch.main:create",
        factory=True,
        host=settings.http_host,
        port=settings.http_port,
        log_level=settings.log_level.lower(),
        # Let uvicorn's messages reach our handlers, and so Admin -> Logs.
        log_config=None,
        access_log=False,
        loop="uvloop" if _has_uvloop() else "auto",
    )
    server = uvicorn.Server(config)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, server.handle_exit, sig, None)

    try:
        loop.run_until_complete(server.serve())
    finally:
        loop.close()


def _has_uvloop() -> bool:
    try:
        import uvloop  # noqa: F401

        return True
    except ImportError:
        return False


if __name__ == "__main__":
    run()
