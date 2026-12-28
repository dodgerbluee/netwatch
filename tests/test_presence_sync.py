"""Presence and block state must recover from missed events and stale snapshots."""

from __future__ import annotations

import asyncio
import json

import websockets

from netwatch.config import OPNsenseConfig, UniFiConfig
from netwatch.db import session as db
from netwatch.db.models import Device
from netwatch.policy.engine import PolicyEngine
from netwatch.unifi import client as client_module
from netwatch.unifi.alias_sync import full_sync
from netwatch.unifi.client import UnifiClient
from netwatch.unifi.listener import EMPTY_POLLS_BEFORE_OFFLINE, _reconcile_once
from tests.test_access_recovery import MAC, OTHER, stored_device, system  # noqa: F401

NEW = "02:00:00:00:00:09"


async def reconcile(settings, *, empty_polls=0, grace=False):
    async with UnifiClient(settings.unifi) as unifi:
        return await _reconcile_once(
            settings,
            unifi,
            PolicyEngine(settings),
            float("inf") if grace else 0.0,
            empty_polls=empty_polls,
        )


async def set_online(*macs):
    async with db.session_scope() as session:
        for mac in macs:
            device = await session.get(Device, mac)
            device.is_online = True
            device.connection_type = "wireless"


async def test_reconcile_restores_presence_after_missed_connect(system):  # noqa: F811
    settings, controller = system
    controller.active = [{"mac": OTHER, "essid": "Home", "ip": "192.0.2.5"}]
    await reconcile(settings)
    device = await stored_device(OTHER)
    assert device.is_online
    assert device.last_ip == "192.0.2.5"


async def test_reconcile_marks_only_missing_devices_offline(system):  # noqa: F811
    settings, controller = system
    await set_online(MAC, OTHER)
    controller.active = [{"mac": OTHER, "essid": "Home"}]
    await reconcile(settings)
    assert not (await stored_device(MAC)).is_online
    assert (await stored_device(OTHER)).is_online


async def test_transient_empty_client_list_does_not_blank_the_network(system):  # noqa: F811
    settings, _controller = system
    await set_online(OTHER)
    await full_sync(settings)
    assert (await stored_device(OTHER)).is_online
    empty = 0
    for _ in range(EMPTY_POLLS_BEFORE_OFFLINE - 1):
        empty = await reconcile(settings, empty_polls=empty)
        assert (await stored_device(OTHER)).is_online
    await reconcile(settings, empty_polls=empty)
    assert not (await stored_device(OTHER)).is_online


async def test_reconcile_refreshes_block_state_changed_in_unifi(system):  # noqa: F811
    settings, controller = system
    controller.users[MAC].pop("blocked")
    controller.users[OTHER]["blocked"] = True
    await reconcile(settings)
    assert not (await stored_device(MAC)).controller_blocked
    assert (await stored_device(OTHER)).controller_blocked


async def test_missed_unknown_device_is_policed_once_after_grace(system):  # noqa: F811
    settings, controller = system
    controller.users[NEW] = {"mac": NEW}
    controller.active = [{"mac": NEW, "essid": "Home"}]
    await reconcile(settings)
    await reconcile(settings)
    assert controller.commands == [{"cmd": "block-sta", "mac": NEW}]


async def test_grace_period_suppresses_reconciler_enforcement(system):  # noqa: F811
    settings, controller = system
    controller.users[NEW] = {"mac": NEW}
    controller.active = [{"mac": NEW, "essid": "Home"}]
    await reconcile(settings, grace=True)
    assert controller.commands == []
    assert (await stored_device(NEW)).is_online


async def test_wired_presence_is_left_to_opnsense_when_enabled(system):  # noqa: F811
    settings, controller = system
    controller.active = [{"mac": OTHER, "is_wired": True}]
    settings.opnsense = OPNsenseConfig(host="http://firewall.test", api_key="fixture")
    await reconcile(settings)
    assert not (await stored_device(OTHER)).is_online
    settings.opnsense = OPNsenseConfig()
    await reconcile(settings)
    assert (await stored_device(OTHER)).connection_type == "wired"


async def test_sync_reports_blocked_devices_that_are_still_connected(system):  # noqa: F811
    settings, controller = system
    controller.active = [{"mac": MAC, "essid": "Home"}]
    result = await full_sync(settings)
    assert result.blocked_total == 1
    assert result.blocked_but_active == [MAC]


async def test_event_stream_logs_in_again_after_a_clean_close(monkeypatch):
    monkeypatch.setattr(client_module, "WS_BACKOFF_INITIAL", 0.01)
    connections = 0
    logins = 0

    async def serve(ws, *_):
        nonlocal connections
        connections += 1
        await ws.send(json.dumps({"meta": {}, "data": [{"key": f"event-{connections}"}, None]}))
        await ws.send("not json")

    async def login(self):
        nonlocal logins
        logins += 1

    monkeypatch.setattr(UnifiClient, "_login", login)
    async with websockets.serve(serve, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        config = UniFiConfig(host=f"http://127.0.0.1:{port}", username="test", password="fixture")
        async with UnifiClient(config) as unifi:
            stream = unifi.stream_events()
            async with asyncio.timeout(5):
                seen = [await anext(stream), await anext(stream)]
            await stream.aclose()
    assert seen == [{"key": "event-1"}, {"key": "event-2"}]
    assert logins == 2
