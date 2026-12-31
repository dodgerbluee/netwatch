"""Engine that ties policy decisions to side effects.

Side effects:
  - UniFi block / unblock
  - DB action audit row
  - MQTT publish (so HA gets a notification + state update)

The engine is intentionally thin — all decision logic lives in `rules.py`,
so this module is mostly orchestration.
"""

from __future__ import annotations

from netwatch.config import Settings
from netwatch.db.models import (
    ActionKind,
    ActionResult,
    DeviceStatus,
)
from netwatch.db.repository import (
    get_device,
    get_policy,
    record_action,
)
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.mqtt.bus import publish_decision
from netwatch.policy import cooldown
from netwatch.policy.access import access_lock
from netwatch.policy.rules import NOTIFY_VERDICTS, Decision, Verdict, decide
from netwatch.unifi.client import UnifiClient
from netwatch.unifi.events import NetworkEvent

log = get_logger(__name__)


class PolicyEngine:
    """Stateless per-event evaluator."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def evaluate(self, *, event: NetworkEvent, device_created: bool) -> Decision | None:
        """Evaluate a single event and dispatch any required side effects."""

        async with access_lock:
            return await self._evaluate(event=event, device_created=device_created)

    async def _evaluate(self, *, event: NetworkEvent, device_created: bool) -> Decision | None:
        from netwatch.db.config_store import get_config

        general_cfg = await get_config("general")
        enforcement = bool(general_cfg.get("enforcement_enabled", False))

        async with session_scope() as session:
            device = await get_device(session, event.mac)
            policy = await get_policy(session, event.ssid) if event.ssid else None
            if device is None:
                log.warning("policy.no_device", mac=event.mac)
                return None

            device_name = device.name or ""
            was_blocked = bool(device.controller_blocked) or device.status == DeviceStatus.BLOCKED

            decision = decide(
                device=device,
                policy=policy,
                event=event,
                enforcement_enabled=enforcement,
            )

        # Allowed reconnects still publish MQTT state so Home Assistant does
        # not keep reacting to an older retained/last unknown event. We skip
        # the DB action row to avoid noisy history for normal traffic.
        if decision.verdict == Verdict.ALLOW and not device_created:
            await publish_decision(
                event=event,
                decision=decision,
                device_name=device_name,
                first_block=False,
            )
            return decision

        # A confirmed global block needs no replay or fresh alert.
        if decision.verdict == Verdict.REBLOCK:
            await self._reblock(event, decision, device_name)
            return decision

        log.info(
            "policy.decision",
            mac=event.mac,
            verdict=str(decision.verdict),
            block=decision.should_block,
            reason=decision.reason,
        )

        # One notification per MAC per cooldown window; repeat sightings of
        # the same unapproved/flagged device only refresh retained state.
        # Status changes (approve / flag / unblock) re-arm the cooldown.
        notify = decision.verdict in NOTIFY_VERDICTS and cooldown.ready(
            cooldown.alert_key(event.mac)
        )

        # --- side effects -------------------------------------------------
        first_block = False
        scoped = decision.verdict == Verdict.NOTIFY_WRONG_SSID
        blocked = False
        if decision.should_block and cooldown.ready(
            cooldown.reblock_key(event.mac) + (f"/{event.ssid}" if scoped else "")
        ):
            blocked = await self._block(event, scoped=scoped)
            async with session_scope() as session:
                await record_action(
                    session,
                    mac=event.mac,
                    ssid=event.ssid,
                    kind=ActionKind.BLOCK,
                    result=ActionResult.OK if blocked else ActionResult.FAILED,
                    reason=decision.reason,
                    context={
                        "verdict": decision.verdict.value,
                        "scope": "wlan" if scoped else "global",
                    },
                )
                if blocked:
                    first_block = not was_blocked
                    if not scoped and (current := await get_device(session, event.mac)):
                        current.controller_blocked = True
        elif notify:
            async with session_scope() as session:
                await record_action(
                    session,
                    mac=event.mac,
                    ssid=event.ssid,
                    kind=ActionKind.NOTIFY,
                    result=ActionResult.OK,
                    reason=decision.reason,
                    context={"verdict": decision.verdict.value},
                )

        await publish_decision(
            event=event,
            decision=decision,
            device_name=device_name,
            first_block=first_block,
            notify=notify,
            blocked=blocked or was_blocked,
        )
        return decision

    async def _reblock(self, event: NetworkEvent, decision: Decision, device_name: str) -> None:
        await publish_decision(
            event=event,
            decision=decision,
            device_name=device_name,
            first_block=False,
            blocked=True,
        )

    async def _block(self, event: NetworkEvent, *, scoped: bool) -> bool:
        try:
            async with UnifiClient(self._settings.unifi) as unifi:
                if scoped:
                    await unifi.enforce_ssid_restrictions(
                        event.mac, {event.ssid}, only_ssid=event.ssid
                    )
                    return True
                return await unifi.block_client(event.mac)
        except Exception as exc:
            log.warning("policy.block.failed", mac=event.mac, error=repr(exc))
            return False
