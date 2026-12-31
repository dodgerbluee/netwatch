"""MQTT bridge — publishes state + listens for HA commands."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import aiomqtt
from sqlalchemy import func, select

from netwatch import health
from netwatch.config import Settings
from netwatch.db.models import Device, DeviceStatus
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.mac import normalize_mac
from netwatch.mqtt.bus import subscribe_decisions
from netwatch.mqtt.discovery import binary_sensor, sensor
from netwatch.policy.rules import NOTIFY_VERDICTS, Verdict

log = get_logger(__name__)


def _topic(base: str, *parts: str) -> str:
    return "/".join([base, *parts])


async def run_mqtt_bridge(settings: Settings) -> None:
    """Connect to MQTT, publish discovery + state, subscribe to commands."""

    mqtt_cfg = settings.mqtt
    base_url = f"http://{settings.http_host}:{settings.http_port}"
    base = mqtt_cfg.base_topic
    discovery = mqtt_cfg.discovery_prefix
    # Unique client ID to avoid broker kicking us on ID collision.
    import uuid
    client_id = f"{mqtt_cfg.client_id}-{uuid.uuid4().hex[:8]}"

    while True:
        try:
            async with aiomqtt.Client(
                hostname=mqtt_cfg.host,
                port=mqtt_cfg.port,
                username=mqtt_cfg.username or None,
                password=mqtt_cfg.password or None,
                identifier=client_id,
                will=aiomqtt.Will(
                    topic=_topic(base, "status"),
                    payload=b"down",
                    qos=1,
                    retain=True,
                ),
            ) as client:
                health.ok("mqtt-bridge")
                log.info("mqtt.connected", host=mqtt_cfg.host, port=mqtt_cfg.port)

                # 1. Discovery payloads (retained so HA re-creates entities on
                #    restart without us re-publishing).
                await _publish_discovery(client, base, discovery, base_url)

                # 2. Set status online.
                await client.publish(
                    _topic(base, "status"), b"running", qos=1, retain=True
                )

                # 3. Replace stale retained alert payloads with valid JSON so
                # HA automations that read payload_json.verdict evaluate false
                # on reconnect instead of replaying an old unknown event.
                idle_payload = {
                    "mac": "",
                    "name": "netwatch",
                    "ssid": "",
                    "hostname": "",
                    "ip": "",
                    "ap_mac": "",
                    "verdict": Verdict.ALLOW.value,
                    "severity": "info",
                    "reason": "startup",
                    "blocked": False,
                }
                await client.publish(
                    _topic(base, "last_event"),
                    json.dumps(idle_payload).encode(),
                    qos=1,
                    retain=True,
                )
                await client.publish(
                    _topic(base, "last_event/summary"),
                    b"allow: netwatch -> ?",
                    qos=1,
                    retain=True,
                )
                await client.publish(
                    _topic(base, "alert"), b"off", qos=1, retain=True
                )

                # 4. Publish initial counts.
                await _publish_counts(client, base)

                # 5. Subscribe to commands.
                await client.subscribe(_topic(base, "cmd/+"), qos=1)

                # 6. Run pub + sub loops concurrently.
                await asyncio.gather(
                    _decision_loop(client, base),
                    _command_loop(client, base, settings),
                    _periodic_counts_loop(client, base),
                )
        except aiomqtt.MqttError as exc:
            health.failed("mqtt-bridge", health.describe(exc))
            log.warning("mqtt.disconnected", error=repr(exc), retry_in=5)
            await asyncio.sleep(5)


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------


async def _publish_discovery(
    client: aiomqtt.Client, base: str, discovery: str, base_url: str
) -> None:
    entities: list[tuple[str, dict[str, Any]]] = []

    entities.append(
        (
            f"{discovery}/sensor/netwatch/status/config",
            sensor(
                unique_id="netwatch_status",
                name="Netwatch Status",
                state_topic=_topic(base, "status"),
                icon="mdi:shield-account",
                base_url=base_url,
            ),
        )
    )
    for status in (DeviceStatus.KNOWN, DeviceStatus.FLAGGED, DeviceStatus.UNAPPROVED, DeviceStatus.BLOCKED):
        entities.append(
            (
                f"{discovery}/sensor/netwatch/{status}_count/config",
                sensor(
                    unique_id=f"netwatch_{status}_count",
                    name=f"Netwatch {status.title()} Devices",
                    state_topic=_topic(base, "counts", status.value),
                    icon="mdi:devices",
                    unit_of_measurement="devices",
                    base_url=base_url,
                ),
            )
        )
    entities.append(
        (
            f"{discovery}/sensor/netwatch/last_event/config",
            sensor(
                unique_id="netwatch_last_event",
                name="Netwatch Last Event",
                state_topic=_topic(base, "last_event/summary"),
                json_attributes_topic=_topic(base, "last_event"),
                icon="mdi:bell-ring",
                base_url=base_url,
            ),
        )
    )
    entities.append(
        (
            f"{discovery}/binary_sensor/netwatch/alert/config",
            binary_sensor(
                unique_id="netwatch_alert",
                name="Netwatch Alert",
                state_topic=_topic(base, "alert"),
                base_url=base_url,
                icon="mdi:alert",
            ),
        )
    )
    entities.append(
        (
            f"{discovery}/sensor/netwatch/last_blocked/config",
            sensor(
                unique_id="netwatch_last_blocked",
                name="Netwatch Last Blocked",
                state_topic=_topic(base, "event/blocked/summary"),
                json_attributes_topic=_topic(base, "event/blocked"),
                icon="mdi:shield-off",
                base_url=base_url,
            ),
        )
    )

    for topic, payload in entities:
        await client.publish(
            topic, json.dumps(payload).encode(), qos=1, retain=True
        )
    log.info("mqtt.discovery.published", count=len(entities))


# ---------------------------------------------------------------------------
# Pub loops
# ---------------------------------------------------------------------------


async def _decision_loop(client: aiomqtt.Client, base: str) -> None:
    async for de in subscribe_decisions():
        device_label = de.device_name or de.event.hostname or de.event.mac
        payload = {
            "mac": de.event.mac,
            "name": device_label,
            "ssid": de.event.ssid,
            "hostname": de.event.hostname,
            "ip": de.event.ip,
            "ap_mac": de.event.ap_mac,
            "verdict": de.decision.verdict.value,
            "severity": de.decision.severity,
            "reason": de.decision.reason,
            "blocked": de.blocked,
            "block_requested": de.decision.should_block,
            "observed_at": de.event.observed_at.isoformat(),
        }
        await client.publish(
            _topic(base, "last_event"),
            json.dumps(payload).encode(),
            qos=1,
            retain=True,
        )
        summary = (
            f"{de.decision.verdict.value}: {device_label} "
            f"-> {de.event.ssid or '?'}"
        )
        await client.publish(
            _topic(base, "last_event/summary"),
            summary.encode(),
            qos=1,
            retain=True,
        )
        # Alert binary sensor: on for notify verdicts only. REBLOCK is a
        # handled situation (block re-enforced), not something pending.
        alert_state = "on" if de.decision.verdict in NOTIFY_VERDICTS else "off"
        await client.publish(
            _topic(base, "alert"), alert_state.encode(), qos=1, retain=True
        )

        # Fire-once notification event. Non-retained and cooldown-gated by
        # the engine, so automations can trigger on it without replaying
        # stale alerts on broker reconnect or re-alerting on every retry.
        if de.notify:
            await client.publish(
                _topic(base, "event/alert"),
                json.dumps(payload).encode(),
                qos=1,
                retain=False,
            )

        # Dedicated blocked event — only fires on first-time blocks.
        if de.first_block:
            blocked_payload = {
                "mac": de.event.mac,
                "name": device_label,
                "ssid": de.event.ssid,
                "ip": de.event.ip,
                "reason": de.decision.reason,
                "observed_at": de.event.observed_at.isoformat(),
            }
            await client.publish(
                _topic(base, "event/blocked"),
                json.dumps(blocked_payload).encode(),
                qos=1,
                retain=False,
            )
            await client.publish(
                _topic(base, "event/blocked/summary"),
                f"Blocked: {device_label} on {de.event.ssid or '?'}".encode(),
                qos=1,
                retain=False,
            )


async def _periodic_counts_loop(client: aiomqtt.Client, base: str) -> None:
    while True:
        await asyncio.sleep(30)
        await _publish_counts(client, base)


async def _publish_counts(client: aiomqtt.Client, base: str) -> None:
    async with session_scope() as session:
        counts: dict[DeviceStatus, int] = {}
        for status in DeviceStatus:
            condition = (
                Device.controller_blocked.is_(True)
                if status == DeviceStatus.BLOCKED else Device.status == status
            )
            res = await session.execute(select(func.count(Device.mac)).where(condition))
            counts[status] = int(res.scalar_one())
    for status, n in counts.items():
        await client.publish(
            _topic(base, "counts", status.value), str(n).encode(), qos=1, retain=True
        )


# ---------------------------------------------------------------------------
# Command subscription
# ---------------------------------------------------------------------------


async def _command_loop(
    client: aiomqtt.Client, base: str, settings: Settings
) -> None:
    """Handle incoming `netwatch/cmd/<verb>` messages."""

    async for msg in client.messages:
        topic = str(msg.topic)
        try:
            verb = topic.rsplit("/", 1)[-1]
            payload = json.loads(msg.payload.decode() or "{}")
        except Exception as exc:  # noqa: BLE001
            log.warning("mqtt.cmd.bad_payload", topic=topic, error=repr(exc))
            continue

        mac = normalize_mac(payload.get("mac") or "")
        log.info("mqtt.cmd", verb=verb, mac=mac, payload=payload)
        if not mac:
            continue

        from netwatch.db.models import DeviceKind
        from netwatch.policy.access import change_access

        try:
            if verb in {"unblock", "flag"}:
                await change_access(settings, mac, verb, source="mqtt")
            elif verb == "approve":
                ssids = payload.get("allowed_ssids", [])
                if not isinstance(ssids, list) or not all(
                    isinstance(value, str) for value in ssids
                ):
                    raise ValueError("allowed_ssids must be a list of strings")
                await change_access(
                    settings, mac, "approve", source="mqtt", ssids=ssids,
                    kind=DeviceKind(payload.get("kind", "personal")),
                    owner=payload.get("owner", ""), name=payload.get("name") or "",
                )
            else:
                log.warning("mqtt.cmd.unknown", verb=verb)
        except (ValueError, LookupError) as exc:
            log.warning("mqtt.cmd.rejected", verb=verb, mac=mac, error=str(exc))
