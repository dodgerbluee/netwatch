"""JSON endpoints for outside services and enforcement (Settings, admins only)."""

from __future__ import annotations

import secrets
from typing import Any

import aiomqtt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from netwatch import health
from netwatch.auth.guard import current_user, require_admin
from netwatch.config import MQTTConfig, OPNsenseConfig, Settings, UniFiConfig
from netwatch.logging import get_logger
from netwatch.opnsense.client import OPNsenseClient
from netwatch.unifi.client import UnifiClient

log = get_logger(__name__)

TASKS = {"unifi": "unifi-listener", "mqtt": "mqtt-bridge", "opnsense": "opnsense-poller"}
UNREADABLE = "The saved password cannot be read on this installation. Edit this and enter it again."


class Protection(BaseModel):
    enforcement_enabled: bool


class UniFiForm(BaseModel):
    host: str = Field(max_length=512)
    site: str = Field(default="default", max_length=64)
    username: str = Field(max_length=128)
    password: str = ""
    verify_tls: bool = False
    bootstrap_grace_seconds: int = Field(default=120, ge=0, le=3600)


class MQTTForm(BaseModel):
    host: str = Field(max_length=255)
    port: int = Field(default=1883, ge=1, le=65535)
    username: str = Field(default="", max_length=128)
    password: str = ""
    discovery_prefix: str = "homeassistant"
    base_topic: str = "netwatch"
    client_id: str = "netwatch"


class OPNsenseForm(BaseModel):
    host: str = Field(max_length=512)
    api_key: str = ""
    api_secret: str = ""
    verify_tls: bool = False
    poll_interval_seconds: int = Field(default=120, ge=30, le=86400)


def _web_address(value: str) -> str:
    address = value.strip().rstrip("/")
    if not address.startswith(("http://", "https://")):
        raise HTTPException(400, "The address must start with http:// or https://.")
    return address


def _secret(given: str, saved: str, *, moved: bool, lost: bool, what: str) -> str:
    """A blank field keeps the saved secret, but never sends it to a new address."""
    if given:
        return given
    if saved and moved:
        raise HTTPException(400, f"The address changed, so enter the {what} again.")
    if lost:
        # Saving a blank here would quietly replace the secret with nothing.
        raise HTTPException(400, f"The saved {what} cannot be read. Enter it again.")
    return saved


def _unifi(settings: Settings, form: UniFiForm) -> UniFiConfig:
    host, saved = _web_address(form.host), settings.unifi
    lost = "unifi" in settings.unreadable
    config = UniFiConfig(
        host=host,
        site=form.site.strip() or "default",
        username=form.username.strip(),
        password=_secret(
            form.password,
            saved.password,
            moved=host != saved.host,
            lost=lost,
            what="password",
        ),
        verify_tls=form.verify_tls,
        bootstrap_grace_seconds=form.bootstrap_grace_seconds,
    )
    if not config.configured:
        raise HTTPException(400, "Enter the address, username and password.")
    return config


def _mqtt(settings: Settings, form: MQTTForm) -> MQTTConfig:
    host, username, saved = form.host.strip(), form.username.strip(), settings.mqtt
    if not host:
        raise HTTPException(400, "Enter the address of the broker.")
    moved = (host, form.port) != (saved.host, saved.port)
    lost = "mqtt" in settings.unreadable
    return MQTTConfig(
        host=host,
        port=form.port,
        username=username,
        # A broker without a username has no password either.
        password=_secret(
            form.password,
            saved.password,
            moved=moved,
            lost=lost,
            what="password",
        )
        if username
        else "",
        discovery_prefix=form.discovery_prefix.strip() or "homeassistant",
        base_topic=form.base_topic.strip() or "netwatch",
        client_id=form.client_id.strip() or "netwatch",
    )


def _opnsense(settings: Settings, form: OPNsenseForm) -> OPNsenseConfig:
    host, saved = _web_address(form.host), settings.opnsense
    moved = host != saved.host.rstrip("/")
    lost = "opnsense" in settings.unreadable
    config = OPNsenseConfig(
        host=host,
        api_key=_secret(form.api_key.strip(), saved.api_key, moved=moved, lost=lost, what="key"),
        api_secret=_secret(
            form.api_secret, saved.api_secret, moved=moved, lost=lost, what="secret"
        ),
        verify_tls=form.verify_tls,
        poll_interval_seconds=form.poll_interval_seconds,
    )
    if not (config.api_key and config.api_secret):
        raise HTTPException(400, "Enter the address, key and secret.")
    return config


async def _try_unifi(config: UniFiConfig) -> str:
    async with UnifiClient(config) as client:
        found = len(await client.list_active_clients())
    return f"Connected. {found} {'device is' if found == 1 else 'devices are'} online."


async def _try_mqtt(config: MQTTConfig) -> str:
    async with aiomqtt.Client(
        hostname=config.host,
        port=config.port,
        username=config.username or None,
        password=config.password or None,
        identifier="netwatch-test-" + secrets.token_hex(4),
        timeout=10,
    ):
        return "Connected."


async def _try_opnsense(config: OPNsenseConfig) -> str:
    async with OPNsenseClient(config) as client:
        found = len(await client.get_arp_table())
    return f"Connected. {found} {'address' if found == 1 else 'addresses'} in its table."


SERVICES: dict[str, tuple[type[BaseModel], Any, Any]] = {
    "unifi": (UniFiForm, _unifi, _try_unifi),
    "mqtt": (MQTTForm, _mqtt, _try_mqtt),
    "opnsense": (OPNsenseForm, _opnsense, _try_opnsense),
}
SECRETS = {"password", "api_key", "api_secret"}


def _describe(settings: Settings, name: str) -> dict[str, Any]:
    config = getattr(settings, name)
    values = config.to_dict()
    unreadable = name in settings.unreadable
    on = config.enabled if name == "opnsense" else config.configured
    error = UNREADABLE if unreadable else health.error(TASKS[name]) if on else ""
    return {
        "state": "error" if error else "on" if on else "off",
        "error": error,
        "saved": bool(values["host"]),
        "has_secret": any(values.get(key) for key in SECRETS),
        "values": {key: value for key, value in values.items() if key not in SECRETS},
    }


async def restart(request: Request, name: str) -> None:
    supervisor = getattr(request.app.state, "supervisor", None)
    if supervisor is not None:
        await supervisor.restart_task(TASKS[name])


def build_router(settings: Settings) -> APIRouter:
    router = APIRouter(prefix="/api/ui", dependencies=[Depends(require_admin)])

    async def parse(name: str, request: Request) -> Any:
        if name not in SERVICES:
            raise HTTPException(404, "There is no such integration.")
        form, build, _ = SERVICES[name]
        try:
            return build(settings, form.model_validate_json(await request.body()))
        except ValueError as exc:
            raise HTTPException(400, "Check the values and try again.") from exc

    @router.put("/protection")
    async def protection(body: Protection, request: Request) -> dict[str, bool]:
        await save_general(settings, enforcement_enabled=body.enforcement_enabled)
        log.info(
            "settings.enforcement",
            enabled=body.enforcement_enabled,
            by=current_user(request).id,
        )
        return {"ok": True}

    @router.get("/integrations")
    async def integrations() -> dict[str, Any]:
        return {name: _describe(settings, name) for name in SERVICES} | {
            "api": {"state": "error", "error": "The saved key cannot be read. Replace it."}
            if "general" in settings.unreadable
            else {"state": "on" if settings.api_key else "off", "error": ""}
        }

    @router.put("/integrations/{name}")
    async def save(name: str, request: Request) -> dict[str, bool]:
        config = await parse(name, request)
        await settings.save_section(name, config.to_dict())
        log.info("settings.integration.saved", integration=name, by=current_user(request).id)
        await restart(request, name)
        return {"ok": True}

    @router.post("/integrations/{name}/test")
    async def test(name: str, request: Request) -> dict[str, str]:
        """Try the values in the form. An empty body tries what is saved."""
        if name in SERVICES and not await request.body():
            config = getattr(settings, name)
            if name in settings.unreadable:
                raise HTTPException(502, UNREADABLE)
        else:
            config = await parse(name, request)
        try:
            return {"message": await SERVICES[name][2](config)}
        except Exception as exc:
            log.warning("integration.test.failed", integration=name, error=repr(exc))
            raise HTTPException(502, health.describe(exc)) from exc

    @router.delete("/integrations/{name}")
    async def remove(name: str, request: Request) -> dict[str, bool]:
        if name not in SERVICES:
            raise HTTPException(404, "There is no such integration.")
        await settings.save_section(name, type(getattr(settings, name))().to_dict())
        log.info("settings.integration.removed", integration=name, by=current_user(request).id)
        await restart(request, name)
        return {"ok": True}

    @router.post("/api-key")
    async def new_key(request: Request) -> dict[str, str]:
        key = secrets.token_urlsafe(32)
        await save_general(settings, api_key=key)
        log.info("settings.debug_key.created", by=current_user(request).id)
        return {"key": key}

    @router.delete("/api-key")
    async def revoke_key(request: Request) -> dict[str, bool]:
        await save_general(settings, api_key="")
        log.info("settings.debug_key.revoked", by=current_user(request).id)
        return {"ok": True}

    return router


async def save_general(settings: Settings, **changes: Any) -> None:
    from netwatch.db.config_store import get_config

    await settings.save_section("general", await get_config("general") | changes)
