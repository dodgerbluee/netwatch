"""UniFi -> netwatch synchronization.

Pulls client data from UniFi and applies it to netwatch's Device rows:
  - Friendly names (aliases) from /rest/user
  - Online/offline status from /stat/sta (active clients)
  - Blocked status from /rest/user (blocked flag)
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from sqlalchemy import select

from netwatch.config import Settings
from netwatch.db.models import ConnectionType, Device, DeviceStatus
from netwatch.db.repository import sync_unifi_alias
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.mac import normalize_mac
from netwatch.policy.access import access_lock
from netwatch.unifi.client import UnifiClient, observed_block_states

log = get_logger(__name__)


@dataclass(slots=True)
class SyncResult:
    fetched: int = 0
    aliases_updated: int = 0
    missing: int = 0
    online_marked: int = 0
    offline_marked: int = 0
    blocked_synced: int = 0
    blocked_total: int = 0
    # Blocked in UniFi yet still in its active client list: the block isn't working.
    blocked_but_active: list[str] = field(default_factory=list)


def apply_block_states(devices: Iterable[Device], states: dict[str, bool]) -> int:
    """Copy UniFi's global block flags onto device rows. Returns the change count.

    MACs UniFi doesn't list keep their last confirmed state.
    """
    changed = 0
    for device in devices:
        blocked = states.get(device.mac)
        if blocked is not None and device.controller_blocked != blocked:
            device.controller_blocked = blocked
            changed += 1
    return changed


async def sync_unifi_aliases(settings: Settings) -> SyncResult:
    """Legacy entry point — calls full_sync."""
    return await full_sync(settings)


async def full_sync(settings: Settings) -> SyncResult:
    """Run a full sync pass: names, online/offline, and blocked status."""

    async with access_lock:
        return await _full_sync(settings)


async def _full_sync(settings: Settings) -> SyncResult:
    async with UnifiClient(settings.unifi) as unifi:
        known_clients = await unifi.list_known_clients()
        active_clients = await unifi.list_active_clients()

    active_macs = {normalize_mac(c.get("mac") or "") for c in active_clients if c.get("mac")}
    block_states = observed_block_states(known_clients)
    blocked_macs = {mac for mac, blocked in block_states.items() if blocked}
    log.debug(
        "unifi.sync.blocked_from_unifi", count=len(blocked_macs), macs=list(blocked_macs)[:10]
    )

    result = SyncResult(
        fetched=len(known_clients),
        blocked_total=len(blocked_macs),
        blocked_but_active=sorted(blocked_macs & active_macs),
    )

    async with session_scope() as session:
        # 1. Sync aliases
        candidates = [u for u in known_clients if (u.get("name") or "").strip()]
        for u in candidates:
            mac = normalize_mac(u.get("mac") or "")
            if not mac:
                continue
            changed = await sync_unifi_alias(
                session,
                mac=mac,
                alias=(u.get("name") or "").strip(),
                hostname=(u.get("hostname") or "").strip(),
            )
            if changed:
                result.aliases_updated += 1
            elif await session.get(Device, mac) is None:
                result.missing += 1

        # 2. Sync online/offline status
        all_devices = (await session.execute(select(Device))).scalars().all()
        for device in all_devices:
            # An empty list is more likely a restarting controller than an
            # empty network; the reconciler decides after repeated polls.
            if not active_clients:
                break
            is_active = device.mac in active_macs
            # active_macs only ever holds UniFi *wireless* associations, so a
            # wired device is always absent from it. Marking those offline
            # here would undo what the OPNsense poller just recorded — the two
            # subsystems would flip the same rows against each other forever.
            if not is_active and device.connection_type == ConnectionType.WIRED:
                continue
            if device.is_online != is_active:
                device.is_online = is_active
                if is_active:
                    result.online_marked += 1
                else:
                    result.offline_marked += 1

        # Observe the controller without replaying stale local blocks.
        existing_macs = {d.mac for d in all_devices}
        result.blocked_synced += apply_block_states(all_devices, block_states)

        # Create device rows for blocked clients not yet in DB
        known_by_mac = {normalize_mac(u.get("mac") or ""): u for u in known_clients}
        for mac in blocked_macs - existing_macs:
            u = known_by_mac.get(mac, {})
            device = Device(
                mac=mac,
                name=(u.get("name") or "").strip() or mac,
                hostname=(u.get("hostname") or "").strip(),
                oui=(u.get("oui") or "").strip(),
                status=DeviceStatus.UNAPPROVED,
                controller_blocked=True,
                is_online=False,
            )
            session.add(device)
            result.blocked_synced += 1

    log.info(
        "unifi.full_sync.done",
        fetched=result.fetched,
        aliases=result.aliases_updated,
        online=result.online_marked,
        offline=result.offline_marked,
        blocked=result.blocked_synced,
    )
    return result
