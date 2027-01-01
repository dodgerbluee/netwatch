"""Serve the packaged frontend against an isolated, synthetic Netwatch database."""

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import uvicorn
from fastapi import FastAPI
from oidc_fixture import serve_in_background
from unifi_fixture import Controller

from netwatch.auth.passwords import hash_password
from netwatch.config import BootSettings, Settings, UniFiConfig
from netwatch.db.models import Action, Device, Policy, Sighting, User
from netwatch.db.session import get_engine, init_db, session_scope
from netwatch.unifi.client import UnifiClient
from netwatch.web.app import create_app

controller = Controller()
station = "02:00:00:00:00:03"
bystander = "02:00:00:00:00:04"


async def controller_entry(client: UnifiClient) -> UnifiClient:
    return await controller.enter(client)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    await init_db(app.state.settings)
    copies = app.state.settings.data_dir / "backups"
    copies.mkdir()
    (copies / "netwatch-schema0-20260101T000000000000Z.db").write_text("invented")
    app.state.settings.unifi = UniFiConfig(
        host="http://controller.test",
        username="test",
        password="fixture",  # noqa: S106
    )
    for index in range(1, 5):
        mac = f"02:00:00:00:00:{index:02d}"
        controller.users[mac] = {"mac": mac}
    controller.users[station]["blocked"] = True
    controller.wlan("Workshop / IoT", [station, bystander])
    controller.wlan("Guest lab", [])
    controller.wlan("Private IoT", [bystander], policy="allow")
    now = datetime.now(UTC)
    async with session_scope() as session:
        password = hash_password("browser-fixture-only")
        session.add_all(
            [
                User(
                    username="operator", display_name="Alex", password_hash=password, is_admin=True
                ),
                User(username="viewer", display_name="Jamie", password_hash=password),
                User(username="sam", oidc_provider="removed", oidc_subject="invented"),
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
                    status="known",
                    controller_blocked=True,
                    allowed_ssids=["Workshop / IoT"],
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
                # Enough for a second page.
                *(
                    Sighting(
                        mac="02:00:00:00:00:04",
                        event="disconnected",
                        ssid="Workshop / IoT",
                        rssi=-71,
                        observed_at=now - timedelta(days=1, minutes=number),
                    )
                    for number in range(210)
                ),
                *(
                    Action(
                        mac="02:00:00:00:00:04",
                        kind="notify",
                        result="ok",
                        ssid="Workshop / IoT",
                        reason=f"Invented reason {number}",
                        created_at=now - timedelta(days=3, minutes=number),
                    )
                    for number in range(210)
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
        with patch.object(UnifiClient, "__aenter__", controller_entry):
            yield
    finally:
        await get_engine().dispose()


if __name__ == "__main__":
    port = int(os.environ.get("NETWATCH_UI_PORT", "18099"))
    serve_in_background(port + 1)
    with TemporaryDirectory(prefix="netwatch-ui-test-") as directory:
        boot = BootSettings(_env_file=None, data_dir=Path(directory))  # type: ignore[call-arg]
        app = create_app(settings=Settings(boot=boot), lifespan=lifespan)

        @app.post("/fixture/controller/{mode}")
        async def configure_fixture(mode: str) -> dict[str, object]:
            controller.reject = "wlan" if mode == "reject-wlan" else None
            return {
                "users": controller.users,
                "wlans": controller.wlans,
                "commands": controller.commands,
            }

        uvicorn.run(app, host="127.0.0.1", port=port)
