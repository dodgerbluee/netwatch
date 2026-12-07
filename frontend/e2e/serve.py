"""Serve the packaged frontend against an isolated, synthetic Netwatch database."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn
from fastapi import FastAPI

from netwatch.auth.passwords import hash_password
from netwatch.config import BootSettings, Settings
from netwatch.db.models import Action, Device, Policy, Sighting, User
from netwatch.db.session import get_engine, init_db, session_scope
from netwatch.web.app import create_app


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    await init_db(app.state.settings)
    now = datetime.now(UTC)
    async with session_scope() as session:
        password = hash_password("browser-fixture-only")
        session.add_all(
            [
                User(
                    username="operator", display_name="Alex", password_hash=password, is_admin=True
                ),
                User(username="viewer", display_name="Jamie", password_hash=password),
                Policy(ssid="Workshop / IoT", internal_name="Workshop", vlan=30),
                Device(
                    mac="02:00:00:00:00:01",
                    name="Living room speaker",
                    owner="Alex",
                    last_ssid="Workshop / IoT",
                    is_online=True,
                    status="known",
                    kind="iot",
                    connection_type="wireless",
                    last_ip="192.0.2.10",
                    last_seen_at=now,
                    allowed_ssids=["Workshop / IoT"],
                ),
                Device(
                    mac="02:00:00:00:00:02",
                    name="Guest tablet",
                    last_ssid="Guest lab",
                    is_online=True,
                    last_seen_at=now - timedelta(minutes=4),
                    connection_type="wireless",
                    status="unapproved",
                    kind="camera",
                ),
                Device(
                    mac="02:00:00:00:00:03",
                    name="Studio workstation",
                    owner="Jamie",
                    last_seen_at=now - timedelta(hours=2),
                    is_online=False,
                    connection_type="wired",
                    status="blocked",
                    kind="personal",
                ),
                Device(
                    mac="02:00:00:00:00:04",
                    name="Porch camera",
                    last_ssid="Workshop / IoT",
                    is_online=False,
                    last_seen_at=now - timedelta(days=1),
                    connection_type="wireless",
                    status="flagged",
                    kind="camera",
                ),
            ]
        )
        await session.flush()
        session.add_all(
            [
                Sighting(
                    mac="02:00:00:00:00:01",
                    event="connected",
                    ip="192.0.2.10",
                    ssid="Workshop / IoT",
                    rssi=-54,
                    observed_at=now,
                ),
                Sighting(
                    mac="02:00:00:00:00:02",
                    event="roamed",
                    ssid="Guest lab",
                    rssi=-64,
                    observed_at=now - timedelta(minutes=4),
                ),
                Action(
                    mac="02:00:00:00:00:02",
                    kind="policy_violation",
                    result="skipped",
                    ssid="Guest lab",
                    reason="Device joined an unexpected network",
                    context={"source": "web"},
                    created_at=now,
                ),
            ]
        )
    try:
        yield
    finally:
        await get_engine().dispose()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="netwatch-ui-test-") as directory:
        boot = BootSettings(_env_file=None, data_dir=Path(directory))  # type: ignore[call-arg]
        app = create_app(settings=Settings(boot=boot), lifespan=lifespan)
        uvicorn.run(app, host="127.0.0.1", port=18099)
