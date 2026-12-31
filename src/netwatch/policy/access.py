"""Serialize policy, operator, and controller access updates in Netwatch's process."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from netwatch.db.models import ActionKind, ActionResult, DeviceKind, DeviceStatus
from netwatch.db.repository import get_device, list_policies, record_action, set_known, set_status
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.mac import normalize_mac
from netwatch.policy import cooldown
from netwatch.policy.rules import policy_implicitly_allows
from netwatch.unifi.client import UnifiClient

if TYPE_CHECKING:
    from netwatch.config import Settings

log = get_logger(__name__)

# WLAN writes replace entire lists. A per-device lock alone loses updates when
# two devices are changed on the same WLAN.
access_lock = asyncio.Lock()


async def change_access(
    settings: Settings,
    mac: str,
    action: str,
    *,
    source: str,
    ssids: list[str] | None = None,
    ssid: str = "",
    owner: str = "",
    kind: DeviceKind = DeviceKind.PERSONAL,
    name: str = "",
) -> bool | None:
    mac = normalize_mac(mac)
    async with access_lock:
        async with session_scope() as session:
            device = await get_device(session, mac)
            if device is None:
                raise LookupError(mac)
            allowed = list(device.allowed_ssids or [])
            denied = set(device.denied_ssids or [])
            policies = await list_policies(session)
            implicitly_approve = action == "unblock" and device.status == DeviceStatus.UNAPPROVED
            if action == "flag":
                await set_status(session, mac, DeviceStatus.FLAGGED)
                return None
            if action in {"approve", "allow"}:
                allowed = list(dict.fromkeys([*allowed, *(ssids or [])]))
                denied.difference_update(ssids or [])
                device.denied_ssids = sorted(denied)
                await set_known(
                    session,
                    mac,
                    kind=kind if action == "approve" else DeviceKind(device.kind),
                    owner=owner if action == "approve" else device.owner,
                    allowed_ssids=allowed,
                    name=name or None,
                )
            elif action == "unapprove":
                await set_status(session, mac, DeviceStatus.UNAPPROVED)
                device.kind = DeviceKind.UNKNOWN
                device.owner = ""
                device.allowed_ssids = []
            elif action == "deny":
                denied.add(ssid)
                device.denied_ssids = sorted(denied)
                allowed = [value for value in allowed if value != ssid]
                device.allowed_ssids = allowed
            elif (
                # The existing HA one-tap recovery explicitly trusts the MAC.
                implicitly_approve
                and not allowed
                and device.last_ssid
                and device.last_ssid not in denied
            ):
                allowed = [device.last_ssid]
            restricted = denied | {
                policy.ssid
                for policy in policies
                if settings.enforcement_enabled
                and policy.block_wrong_ssid
                and policy.ssid not in allowed
                and not policy_implicitly_allows(policy, device)
            }
        result = None
        global_state = None
        if settings.unifi.configured:
            try:
                async with UnifiClient(settings.unifi) as unifi:
                    if action in {"block", "unapprove"}:
                        result = await unifi.block_client(mac)
                        if result:
                            global_state = True
                    elif action == "deny":
                        await unifi.enforce_ssid_restrictions(mac, {ssid}, only_ssid=ssid)
                        result = True
                    else:
                        # Confirm allowed WLAN paths before lifting the global block.
                        await unifi.enforce_ssid_restrictions(
                            mac, restricted, required_allow=set(allowed), required_deny=denied
                        )
                        result = await unifi.unblock_client(mac)
                        if result:
                            global_state = False
            except Exception as exc:
                log.warning("access.unifi_failed", mac=mac, action=action, error=repr(exc))
                result = False

        async with session_scope() as session:
            device = await get_device(session, mac)
            if device is not None and global_state is not None:
                device.controller_blocked = global_state
                if global_state is False:
                    cooldown.clear(mac)
                    if implicitly_approve:
                        await set_known(
                            session,
                            mac,
                            kind=DeviceKind(device.kind),
                            owner=device.owner,
                            allowed_ssids=allowed,
                        )
            await record_action(
                session,
                mac=mac,
                ssid=ssid or ",".join(allowed),
                kind={
                    "approve": ActionKind.APPROVE,
                    "allow": ActionKind.APPROVE,
                    "unblock": ActionKind.UNBLOCK,
                }.get(action, ActionKind.BLOCK),
                result=(
                    ActionResult.SKIPPED
                    if result is None
                    else ActionResult.OK
                    if result
                    else ActionResult.FAILED
                ),
                reason=f"manual {action}",
                context={
                    "source": source,
                    "controller_ok": result,
                    "unifi_ok": result,
                    "allowed_ssids": allowed,
                },
            )
        return result
