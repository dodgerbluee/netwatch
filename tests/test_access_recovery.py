"""Regression coverage using actual UniFi client request and readback paths."""

from __future__ import annotations

import asyncio

import pytest
from frontend.e2e.unifi_fixture import Controller
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from netwatch.config import Settings, UniFiConfig
from netwatch.db import session as db
from netwatch.db.config_store import set_config
from netwatch.db.models import Base, Device, DeviceStatus, Policy
from netwatch.policy import access, engine
from netwatch.unifi.alias_sync import full_sync
from netwatch.unifi.client import UnifiClient

MAC = "02:00:00:00:00:01"
OTHER = "02:00:00:00:00:02"


@pytest.fixture
async def system(tmp_path, monkeypatch):
    database = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/test.db")
    async with database.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    monkeypatch.setattr(
        db, "_session_factory", async_sessionmaker(database, expire_on_commit=False)
    )
    lock = asyncio.Lock()
    monkeypatch.setattr(access, "access_lock", lock)
    monkeypatch.setattr(engine, "access_lock", lock)
    controller = Controller()

    async def enter(client):
        return await controller.enter(client)

    monkeypatch.setattr(UnifiClient, "__aenter__", enter)
    settings = Settings(
        unifi=UniFiConfig(host="http://controller.test", username="test", password="fixture"),
        enforcement_enabled=True,
    )
    await set_config("general", {"enforcement_enabled": True})
    controller.users[MAC] = {"mac": MAC, "blocked": True}
    controller.users[OTHER] = {"mac": OTHER}
    async with db.session_scope() as session:
        session.add_all(
            [
                Device(
                    mac=MAC,
                    status="known",
                    controller_blocked=True,
                    last_ssid="Home",
                    allowed_ssids=["Home"],
                    owner="Alex",
                ),
                Device(mac=OTHER, status="known", last_ssid="Home", allowed_ssids=["Home"]),
                Policy(ssid="Strict", block_wrong_ssid=True, allow_kinds=["personal"]),
                Policy(ssid="Home", auto_block_unknown=True),
            ]
        )
    controller.wlan("Home", [MAC, OTHER])
    controller.wlan("Strict", [])
    controller.wlan("Guest", [OTHER])
    yield settings, controller
    await database.dispose()


async def stored_device(mac=MAC):
    async with db.session_scope() as session:
        return await session.get(Device, mac)


async def test_approval_clears_global_and_allowed_wlan_and_keeps_other_entries(system):
    settings, controller = system
    assert await access.change_access(settings, MAC, "approve", source="web", ssids=["Home"])
    assert not controller.users[MAC].get("blocked")
    assert controller.wlans["Home"]["mac_filter_list"] == [OTHER]
    assert controller.wlans["Strict"]["mac_filter_list"] == []
    assert (await stored_device()).status == DeviceStatus.KNOWN
    assert not (await stored_device()).controller_blocked
    assert [entry["cmd"] for entry in controller.commands] == ["wlan", "unblock-sta"]


async def test_controller_http_200_error_is_failure_and_blocks_are_not_replayed(system):
    settings, controller = system
    controller.reject = "wlan"
    assert await access.change_access(settings, MAC, "approve", source="mqtt") is False
    assert controller.users[MAC]["blocked"]
    assert (await stored_device()).controller_blocked
    assert [entry["cmd"] for entry in controller.commands] == ["wlan"]
    controller.reject = None
    controller.users[MAC].pop("blocked")
    await full_sync(settings)
    assert not (await stored_device()).controller_blocked
    assert [entry["cmd"] for entry in controller.commands] == ["wlan"]


async def test_missing_mac_and_unverified_wlan_leave_confirmed_block(system):
    settings, controller = system
    controller.ignore_wlan_writes = True
    assert await access.change_access(settings, MAC, "unblock", source="web") is False
    controller.ignore_wlan_writes = False
    del controller.users[MAC]
    assert await access.change_access(settings, MAC, "unblock", source="web") is False
    await full_sync(settings)
    assert (await stored_device()).controller_blocked


async def test_concurrent_network_denials_preserve_both_macs_and_explicit_policy(system):
    settings, controller = system
    await asyncio.gather(
        *(
            access.change_access(settings, mac, "deny", source="web", ssid="Guest")
            for mac in [MAC, OTHER]
        )
    )
    assert set(controller.wlans["Guest"]["mac_filter_list"]) == {MAC, OTHER}
    await access.change_access(settings, MAC, "unblock", source="web")
    assert MAC in controller.wlans["Guest"]["mac_filter_list"]
    await access.change_access(settings, MAC, "allow", source="web", ssids=["Guest"])
    assert controller.wlans["Guest"]["mac_filter_list"] == [OTHER]


async def test_failed_automatic_block_throttled_and_failed_unblock_does_not_approve(
    system, make_event
):
    settings, controller = system
    async with db.session_scope() as session:
        device = await session.get(Device, OTHER)
        device.status = "unapproved"
    policy = engine.PolicyEngine(settings)
    controller.reject = "block-sta"
    event = make_event(event_mac=OTHER, ssid="Home")
    for _ in range(3):
        await policy.evaluate(event=event, device_created=False)
    assert [entry["cmd"] for entry in controller.commands].count("block-sta") == 1
    controller.reject = "unblock-sta"
    assert await access.change_access(settings, OTHER, "unblock", source="mqtt") is False
    assert (await stored_device(OTHER)).status == DeviceStatus.UNAPPROVED


async def test_wrong_ssid_deny_is_local_not_global(system, make_event):
    settings, controller = system
    policy = engine.PolicyEngine(settings)
    await policy.evaluate(event=make_event(event_mac=OTHER, ssid="Strict"), device_created=False)
    assert controller.wlans["Strict"]["mac_filter_list"] == [OTHER]
    assert controller.wlans["Home"]["mac_filter_list"] == [MAC, OTHER]
    assert [entry["cmd"] for entry in controller.commands] == ["wlan"]
    assert not (await stored_device(OTHER)).controller_blocked


@pytest.mark.parametrize("reverted", [False, True])
async def test_deployed_database_migration_preserves_rows_and_is_idempotent(tmp_path, reverted):
    database = create_async_engine(f"sqlite+aiosqlite:///{tmp_path}/old.db")
    async with database.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.execute(
            Device.__table__.insert(),
            [
                {"mac": MAC, "status": "blocked", "name": "Legacy", "allowed_ssids": ["Home"]},
                {
                    "mac": OTHER,
                    "status": "known",
                    "name": "Already cleared",
                    "allowed_ssids": ["Home"],
                },
            ],
        )
        for field in ("denied_ssids", "controller_blocked"):
            await conn.execute(text(f"ALTER TABLE devices DROP COLUMN {field}"))
        if reverted:
            await conn.execute(text("ALTER TABLE devices ADD COLUMN is_blocked BOOLEAN DEFAULT 1"))
        for _ in range(2):
            await conn.run_sync(db._add_missing_columns)
        rows = (
            await conn.execute(
                text(
                    "SELECT status, controller_blocked, name, allowed_ssids, denied_ssids "
                    "FROM devices ORDER BY mac"
                )
            )
        ).all()
        assert rows == [
            ("unapproved", 1, "Legacy", '["Home"]', "[]"),
            ("known", 0, "Already cleared", '["Home"]', "[]"),
        ]
    await database.dispose()
