"""UniFi event listener task.

Long-running coroutine that:
  1. Connects to the UniFi WebSocket.
  2. Normalizes each event.
  3. Hands it to the policy engine.
  4. Records the sighting + any resulting action.

Also runs a periodic reconciler (every 60s) that treats the REST client
lists as the truth: it creates synthetic CONNECTED sightings for anything we
haven't seen via WS, marks missing Wi-Fi clients offline, and refreshes each
device's global block state.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import structlog
from sqlalchemy import select

from netwatch import health
from netwatch.config import Settings
from netwatch.db.models import ConnectionType, Device, SightingEvent
from netwatch.db.repository import (
    mark_offline,
    record_sighting,
    upsert_device_from_sighting,
)
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.mac import normalize_mac
from netwatch.policy.access import access_lock
from netwatch.policy.engine import PolicyEngine
from netwatch.unifi.alias_sync import apply_block_states, sync_unifi_aliases
from netwatch.unifi.client import UnifiClient, observed_block_states
from netwatch.unifi.events import NetworkEvent, normalize

log = get_logger(__name__)

# UniFi can briefly report zero clients while its Network app restarts. Only
# believe an empty list once it has repeated this many times.
EMPTY_POLLS_BEFORE_OFFLINE = 3


async def run_unifi_listener(settings: Settings) -> None:
    """Entry point used by the Supervisor."""

    bootstrap_until = time.monotonic() + settings.unifi.bootstrap_grace_seconds
    engine = PolicyEngine(settings)

    async with UnifiClient(settings.unifi) as unifi:
        await _seed_active_clients(unifi, bootstrap_until)
    health.ok("unifi-listener")

    # Pull friendly aliases right after the snapshot so the UI shows good
    # names from the very first page load. Uses its own UniFi session so
    # we don't share the long-lived WebSocket client.
    try:
        await sync_unifi_aliases(settings)
    except Exception as exc:
        log.warning("unifi.alias_sync.bootstrap_failed", error=repr(exc))

    async with UnifiClient(settings.unifi) as unifi:
        await asyncio.gather(
            _ws_loop(unifi, engine, bootstrap_until),
            _reconcile_loop(settings, unifi, engine, bootstrap_until, interval=60),
            _alias_resync_loop(settings, interval_seconds=86400),
        )


# ---------------------------------------------------------------------------
# Initial fill: snapshot existing associations so we don't lose state on
# every restart, but don't notify about devices that were already there.
# ---------------------------------------------------------------------------


async def _seed_active_clients(unifi: UnifiClient, bootstrap_until: float) -> None:
    log.info("unifi.bootstrap.start")
    clients = await unifi.list_active_clients()
    async with session_scope() as session:
        for c in clients:
            mac = normalize_mac(c.get("mac") or "")
            if not mac:
                continue
            ssid = c.get("essid") or ""
            await upsert_device_from_sighting(
                session,
                mac=mac,
                ssid=ssid,
                ip=c.get("ip") or "",
                ap_mac=normalize_mac(c.get("ap_mac") or ""),
                hostname=c.get("hostname") or c.get("name") or "",
                oui=c.get("oui") or "",
                connection_type=ConnectionType.WIRED if c.get("is_wired") else None,
            )
            await record_sighting(
                session,
                mac=mac,
                event=SightingEvent.CONNECTED,
                ssid=ssid,
                ip=c.get("ip") or "",
                ap_mac=normalize_mac(c.get("ap_mac") or ""),
                rssi=c.get("rssi") if isinstance(c.get("rssi"), int) else None,
                raw={"source": "bootstrap", **c},
            )
    log.info(
        "unifi.bootstrap.done",
        count=len(clients),
        grace_remaining=int(bootstrap_until - time.monotonic()),
    )


# ---------------------------------------------------------------------------
# WebSocket consumer
# ---------------------------------------------------------------------------


async def _ws_loop(unifi: UnifiClient, engine: PolicyEngine, bootstrap_until: float) -> None:
    async for raw in unifi.stream_events():
        evt = normalize(raw)
        if evt is None:
            continue
        try:
            await _handle_event(evt, engine, bootstrap_until)
        except Exception as exc:
            # One bad event must not restart the listener (and its grace period).
            log.warning("event.failed", mac=evt.mac, error=repr(exc))


# ---------------------------------------------------------------------------
# Reconciler: safety net against missed events
# ---------------------------------------------------------------------------


async def _reconcile_loop(
    settings: Settings,
    unifi: UnifiClient,
    engine: PolicyEngine,
    bootstrap_until: float,
    *,
    interval: int,
) -> None:
    empty_polls = 0
    while True:
        await asyncio.sleep(interval)
        try:
            empty_polls = await _reconcile_once(
                settings, unifi, engine, bootstrap_until, empty_polls=empty_polls
            )
            health.ok("unifi-listener")
        except Exception as exc:
            health.failed("unifi-listener", health.describe(exc))
            log.warning("unifi.reconcile.failed", error=repr(exc))


async def _reconcile_once(
    settings: Settings,
    unifi: UnifiClient,
    engine: PolicyEngine,
    bootstrap_until: float,
    *,
    empty_polls: int = 0,
) -> int:
    """Align the DB with UniFi. Returns the updated consecutive-empty-poll count."""

    joined: list[tuple[NetworkEvent, bool]] = []
    # Fetch and store under the lock so a block made meanwhile isn't undone
    # by an older snapshot.
    async with access_lock:
        clients = await unifi.list_active_clients()
        block_states = observed_block_states(await unifi.list_known_clients())
        empty_polls = 0 if clients else empty_polls + 1

        async with session_scope() as session:
            devices = {d.mac: d for d in (await session.scalars(select(Device))).all()}
            apply_block_states(devices.values(), block_states)

            seen: set[str] = set()
            for client in clients:
                evt = _client_event(client)
                if evt is None:
                    continue
                seen.add(evt.mac)
                # OPNsense owns wired presence when enabled; two writers
                # would flip the same rows back and forth.
                if evt.is_wired and settings.opnsense.enabled:
                    continue
                before = devices.get(evt.mac)
                is_join = (
                    before is None
                    or not before.is_online
                    or bool(evt.ssid and evt.ssid != before.last_ssid)
                )
                _device, created = await upsert_device_from_sighting(
                    session,
                    mac=evt.mac,
                    ssid=evt.ssid,
                    ip=evt.ip,
                    ap_mac=evt.ap_mac,
                    hostname=evt.hostname,
                    oui=evt.oui,
                    connection_type=ConnectionType.WIRED if evt.is_wired else None,
                )
                if is_join:
                    await record_sighting(
                        session,
                        mac=evt.mac,
                        event=evt.event,
                        ssid=evt.ssid,
                        ip=evt.ip,
                        ap_mac=evt.ap_mac,
                        rssi=evt.rssi,
                        raw=evt.raw,
                    )
                    joined.append((evt, created))

            if clients or empty_polls >= EMPTY_POLLS_BEFORE_OFFLINE:
                for mac, device in devices.items():
                    if (
                        device.is_online
                        and device.connection_type != ConnectionType.WIRED
                        and mac not in seen
                    ):
                        await mark_offline(session, mac)
            else:
                log.warning("unifi.reconcile.empty_client_list", consecutive=empty_polls)

    # The engine takes access_lock itself, so evaluate after releasing it.
    if time.monotonic() >= bootstrap_until:
        for evt, created in joined:
            await engine.evaluate(event=evt, device_created=created)
    return empty_polls


def _client_event(client: dict[str, Any]) -> NetworkEvent | None:
    """Express an active-client row as the connect event we may have missed."""
    mac = normalize_mac(client.get("mac") or "")
    if not mac:
        return None
    return NetworkEvent(
        mac=mac,
        event=SightingEvent.CONNECTED,
        ssid=client.get("essid") or "",
        hostname=client.get("hostname") or client.get("name") or "",
        oui=client.get("oui") or "",
        ip=client.get("ip") or "",
        ap_mac=normalize_mac(client.get("ap_mac") or ""),
        rssi=client.get("rssi") if isinstance(client.get("rssi"), int) else None,
        is_wired=bool(client.get("is_wired")),
        raw={"source": "reconcile", **client},
    )


# ---------------------------------------------------------------------------
# Daily alias resync: catches names you add in UniFi after netwatch started
# ---------------------------------------------------------------------------


async def _alias_resync_loop(settings: Settings, *, interval_seconds: int) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            await sync_unifi_aliases(settings)
        except Exception as exc:
            log.warning("unifi.alias_sync.periodic_failed", error=repr(exc))


# ---------------------------------------------------------------------------
# Per-event handler
# ---------------------------------------------------------------------------


async def _handle_event(evt: NetworkEvent, engine: PolicyEngine, bootstrap_until: float) -> None:
    in_grace = time.monotonic() < bootstrap_until
    structlog.contextvars.bind_contextvars(mac=evt.mac, ssid=evt.ssid, event=str(evt.event))
    try:
        async with session_scope() as session:
            if evt.event == SightingEvent.DISCONNECTED:
                await record_sighting(
                    session,
                    mac=evt.mac,
                    event=evt.event,
                    ssid=evt.ssid,
                    ip=evt.ip,
                    ap_mac=evt.ap_mac,
                    rssi=evt.rssi,
                    raw=evt.raw,
                )
                await mark_offline(session, evt.mac)
                return

            _device, created = await upsert_device_from_sighting(
                session,
                mac=evt.mac,
                ssid=evt.ssid,
                ip=evt.ip,
                ap_mac=evt.ap_mac,
                hostname=evt.hostname,
                oui=evt.oui,
                connection_type=ConnectionType.WIRED if evt.is_wired else None,
            )

            await record_sighting(
                session,
                mac=evt.mac,
                event=evt.event,
                ssid=evt.ssid,
                ip=evt.ip,
                ap_mac=evt.ap_mac,
                rssi=evt.rssi,
                raw=evt.raw,
            )

        # Policy evaluation happens outside the DB scope to avoid holding the
        # transaction open across network I/O (UniFi block calls, MQTT publish).
        if in_grace:
            log.debug("event.skip.bootstrap_grace")
            return

        await engine.evaluate(event=evt, device_created=created)
    finally:
        structlog.contextvars.unbind_contextvars("mac", "ssid", "event")
