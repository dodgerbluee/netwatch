"""Same-origin data and entry points for the Angular frontend."""

from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select

from netwatch.db.models import Action, Device
from netwatch.db.repository import (
    Place,
    action_choices,
    get_device,
    list_actions_with_names,
    list_owners,
    list_policies,
    recent_sightings,
)
from netwatch.db.session import session_scope
from netwatch.logging import get_logger
from netwatch.mac import normalize_mac

log = get_logger(__name__)

DEVICE_FIELDS = (
    "mac name hostname oui kind owner status allowed_ssids denied_ssids notes last_ssid last_ip "
    "last_ap_mac last_seen_at first_seen_at connection_type is_online controller_blocked remembered"
)
POLICY_FIELDS = (
    "id ssid internal_name vlan allow_kinds allow_owners auto_block_unknown "
    "block_wrong_ssid description"
)
# How many rows of a growing list go to the browser at once.
PAGE = 200
SIGHTING_FIELDS = "id mac event ssid ip ap_mac rssi observed_at"
ACTION_FIELDS = "id mac ssid kind result reason context created_at"


class RememberRequest(BaseModel):
    macs: list[str] = Field(min_length=1, max_length=500)
    remembered: bool


def fields(row: Any, columns: str) -> dict[str, Any]:
    result = {}
    for name in columns.split():
        value = getattr(row, name)
        if isinstance(value, datetime) and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        result[name] = value
    return result


def register_frontend(app: FastAPI, index: Path) -> None:
    built = index.is_file()

    async def render_frontend() -> FileResponse:
        if not built:
            raise HTTPException(503, "The frontend is not built. See Development in the README.")
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    for path in (
        "/",
        "/networks",
        "/policies",
        "/history",
        "/mqtt",
        "/device/{mac}",
        "/settings",
        "/settings/{tab}",
        "/admin",
        "/admin/{tab}",
    ):
        app.add_api_route(path, render_frontend, include_in_schema=False)

    @app.get("/api/ui/inventory")
    async def inventory() -> dict[str, Any]:
        async with session_scope() as session:
            devices = (
                await session.scalars(
                    select(Device).order_by(
                        Device.is_online.desc(), Device.last_seen_at.desc().nullslast(), Device.mac
                    )
                )
            ).all()
            policies = await list_policies(session)
            owners = await list_owners(session)
        return {
            "devices": [fields(device, DEVICE_FIELDS) for device in devices],
            "policies": [fields(policy, POLICY_FIELDS) for policy in policies],
            "owners": owners,
        }

    @app.post("/api/ui/remember")
    async def remember(body: RememberRequest, request: Request) -> dict[str, int]:
        macs = {normalize_mac(mac) for mac in body.macs}
        async with session_scope() as session:
            devices = (await session.scalars(select(Device).where(Device.mac.in_(macs)))).all()
            for device in devices:
                device.remembered = body.remembered
        if not devices:
            raise HTTPException(404, "Device not found")
        log.info(
            "ui.device.remembered",
            count=len(devices),
            remembered=body.remembered,
            by=request.state.user.id,
        )
        return {"updated": len(devices)}

    @app.post("/api/ui/verify")
    async def verify_with_controller() -> dict[str, Any]:
        """Re-read presence and block state from UniFi right now."""
        from netwatch.unifi.alias_sync import full_sync

        settings = app.state.settings
        if not settings.unifi.configured:
            raise HTTPException(400, "UniFi is not configured.")
        try:
            result = await full_sync(settings)
        except Exception as exc:
            log.warning("ui.verify.failed", error=repr(exc))
            raise HTTPException(502, "UniFi could not be reached. Nothing was verified.") from exc
        return {
            "blocked": result.blocked_total,
            "corrected": result.blocked_synced,
            "blocked_but_active": result.blocked_but_active,
        }

    @app.get("/api/ui/device/{mac}")
    async def device_detail(mac: str) -> dict[str, Any]:
        mac = normalize_mac(mac)
        async with session_scope() as session:
            device = await get_device(session, mac)
            if device is None:
                raise HTTPException(404, "Device not found")
            sightings = await recent_sightings(session, mac=mac, limit=25)
            actions = (
                await session.scalars(
                    select(Action)
                    .where(Action.mac == mac)
                    .order_by(Action.created_at.desc())
                    .limit(25)
                )
            ).all()
        return {
            "device": fields(device, DEVICE_FIELDS),
            "sightings": [fields(sighting, SIGHTING_FIELDS) for sighting in sightings],
            "actions": [fields(action, ACTION_FIELDS) for action in actions],
        }

    @app.get("/api/ui/history")
    async def history(mac: str | None = None, before: str = "") -> dict[str, Any]:
        place = _place(before)
        async with session_scope() as session:
            rows = await recent_sightings(session, mac=mac, before=place, limit=PAGE + 1)
        return {
            "items": [fields(row, SIGHTING_FIELDS) for row in rows[:PAGE]],
            "next": _next(rows, "observed_at"),
        }

    @app.get("/api/ui/mqtt")
    async def mqtt(
        event: str = "", network: str = "", q: str = "", before: str = ""
    ) -> dict[str, Any]:
        place = _place(before)
        async with session_scope() as session:
            rows = await list_actions_with_names(
                session,
                kind=event,
                ssid=network,
                search=q.strip(),
                before=place,
                limit=PAGE + 1,
            )
            kinds, networks = await action_choices(session)
        return {
            "items": [
                fields(action, ACTION_FIELDS) | {"name": name} for action, name in rows[:PAGE]
            ],
            "next": _next([action for action, _ in rows], "created_at"),
            "kinds": kinds,
            "networks": networks,
        }


def _next(rows: Sequence[Any], column: str) -> str | None:
    """Where the next page starts, or None when this is the last one."""
    if len(rows) <= PAGE:
        return None
    last = rows[PAGE - 1]
    return f"{getattr(last, column).replace(tzinfo=None).isoformat()}_{last.id}"


def _place(before: str) -> Place | None:
    if not before:
        return None
    try:
        at, _, number = before.partition("_")
        return datetime.fromisoformat(at).replace(tzinfo=UTC), int(number)
    except ValueError as exc:
        raise HTTPException(400, "That page does not exist. Start again from the newest.") from exc


def mutation_response(request: Request) -> JSONResponse:
    return JSONResponse(
        {"ok": True, "controller_ok": getattr(request.state, "controller_ok", None)}
    )
