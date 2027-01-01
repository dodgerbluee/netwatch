"""FastAPI app factory.

Mounted endpoints:
  GET  /, /networks, ...  the Angular frontend
  /api/ui/*               its data (see frontend, account_api, admin_api, integrations_api)
  POST /devices/{mac}/*   mutate device (approve / rename / owner / networks / block)
  POST /policies/{ssid}   add or edit a network policy; DELETE removes it (admins)
  GET  /healthz           liveness (no deps)
  GET  /readyz            readiness (checks DB)
  GET  /export            stream a consistent SQLite snapshot
  POST /import            restore an uploaded SQLite snapshot
  GET  /api/debug         read-only state for troubleshooting, with an API key
"""

from __future__ import annotations

import hmac
import shutil
import tempfile
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import update
from starlette.background import BackgroundTask
from starlette.types import Scope

from netwatch.auth import guard
from netwatch.auth.oidc_routes import build_router as build_oidc_router
from netwatch.auth.routes import build_router as build_auth_router
from netwatch.config import Settings
from netwatch.db.models import Device, DeviceKind
from netwatch.db.repository import get_device, get_policy, list_policies, upsert_policy
from netwatch.db.session import get_engine, session_scope
from netwatch.logging import get_logger
from netwatch.mac import normalize_mac
from netwatch.policy.access import change_access
from netwatch.version import VERSION
from netwatch.web import account_api, admin_api, integrations_api
from netwatch.web.frontend import mutation_response, register_frontend

log = get_logger(__name__)

PACKAGE_ROOT = Path(__file__).resolve().parent
TEMPLATES_DIR = PACKAGE_ROOT / "templates"
STATIC_DIR = PACKAGE_ROOT / "static"

Lifespan = Callable[[FastAPI], AbstractAsyncContextManager[None]]


class StaticAssets(StaticFiles):
    """Hashed frontend files never change; everything else is checked on each load."""

    async def get_response(self, path: str, scope: Scope) -> Response:
        response = await super().get_response(path, scope)
        hashed = path.startswith("frontend/browser/") and not path.endswith(".html")
        response.headers["Cache-Control"] = (
            "public, max-age=31536000, immutable" if hashed else "no-cache"
        )
        return response


def create_app(*, settings: Settings, lifespan: Lifespan | None = None) -> FastAPI:
    app = FastAPI(
        title="netwatch",
        version=VERSION,
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url=None,
    )
    app.state.settings = settings
    app.mount("/static", StaticAssets(directory=str(STATIC_DIR)), name="static")

    guard.install(app, settings)
    app.add_middleware(guard.SmallPublicBodies)
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    app.include_router(build_auth_router(settings=settings, templates=templates))
    app.include_router(build_oidc_router(settings=settings))
    app.include_router(account_api.build_router(settings))
    app.include_router(integrations_api.build_router(settings))
    app.include_router(admin_api.build_router(settings))
    register_frontend(app, STATIC_DIR / "frontend" / "browser" / "index.html")
    _register_routes(app)
    return app


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


def _register_routes(app: FastAPI) -> None:
    settings: Settings = app.state.settings

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "version": VERSION}

    @app.get("/readyz", include_in_schema=False)
    async def readyz() -> dict[str, str]:
        # Ping DB to verify init_db ran and engine is responsive.
        try:
            engine = get_engine()
            async with engine.connect() as conn:
                await conn.exec_driver_sql("SELECT 1")
        except Exception as exc:
            log.warning("readyz.failed", error=repr(exc))
            raise HTTPException(503, "The database is not ready.") from exc
        return {"status": "ready"}

    # ----- Device mutations ---------------------------------------------

    @app.post("/devices/{mac}/approve")
    async def approve(
        mac: str,
        request: Request,
        owner: Annotated[str, Form()] = "",
        kind: Annotated[DeviceKind, Form()] = DeviceKind.PERSONAL,
        allowed_ssids: Annotated[str, Form()] = "",
        name: Annotated[str, Form()] = "",
    ) -> JSONResponse:
        requested = (await request.form()).getlist("ssid")
        ssids = [str(value) for value in requested] or [
            value.strip() for value in allowed_ssids.split(",") if value.strip()
        ]
        await _change_access(
            request, mac, "approve", ssids=ssids, owner=owner.strip(), kind=kind, name=name.strip()
        )
        return mutation_response(request)

    @app.post("/devices/{mac}/allow-ssid")
    async def allow_ssid(
        mac: str, request: Request, ssid: Annotated[str, Form()] = ""
    ) -> JSONResponse:
        if not ssid.strip():
            raise HTTPException(400, "Choose a network.")
        await _change_access(request, mac, "allow", ssids=[ssid])
        return mutation_response(request)

    @app.post("/devices/{mac}/block-ssid")
    async def block_ssid(
        mac: str, request: Request, ssid: Annotated[str, Form()] = ""
    ) -> JSONResponse:
        if not ssid.strip():
            raise HTTPException(400, "Choose a network.")
        await _change_access(request, mac, "deny", ssid=ssid)
        return mutation_response(request)

    @app.post("/devices/{mac}/allow-all-ssids")
    async def allow_all_ssids(mac: str, request: Request) -> JSONResponse:
        async with session_scope() as session:
            ssids = [policy.ssid for policy in await list_policies(session)]
        await _change_access(request, mac, "allow", ssids=ssids)
        return mutation_response(request)

    @app.post("/devices/{mac}/rename")
    async def rename(mac: str, request: Request, name: Annotated[str, Form()] = "") -> JSONResponse:
        mac = normalize_mac(mac)
        new_name = name.strip()
        if not new_name:
            raise HTTPException(400, "Enter a name.")
        async with session_scope() as session:
            await session.execute(update(Device).where(Device.mac == mac).values(name=new_name))
        log.info("ui.device.renamed", mac=mac, by=guard.current_user(request).id)
        if settings.unifi.configured:
            from netwatch.unifi.client import UnifiClient

            try:
                async with UnifiClient(settings.unifi) as unifi:
                    request.state.controller_ok = await unifi.rename_client(mac, new_name)
            except Exception as exc:
                request.state.controller_ok = False
                log.warning("ui.rename.unifi_failed", mac=mac, error=repr(exc))
        return mutation_response(request)

    @app.post("/devices/{mac}/owner")
    async def update_owner(
        mac: str, request: Request, owner: Annotated[str, Form()] = ""
    ) -> JSONResponse:
        async with session_scope() as session:
            device = await get_device(session, mac)
            if device is None:
                raise HTTPException(404, "Device not found")
            device.owner = owner.strip()
        log.info("ui.device.owner_changed", mac=device.mac, by=guard.current_user(request).id)
        return mutation_response(request)

    async def change(mac: str, request: Request) -> JSONResponse:
        await _change_access(request, mac, request.url.path.rsplit("/", 1)[1])
        return mutation_response(request)

    for action in ("unapprove", "block", "unblock"):
        app.add_api_route(f"/devices/{{mac}}/{action}", change, methods=["POST"], name=action)

    # ----- Policies CRUD -------------------------------------------------

    @app.post("/policies/{ssid:path}", dependencies=[Depends(guard.require_admin)])
    async def update_policy(
        ssid: str,
        request: Request,
        internal_name: Annotated[str, Form()] = "",
        vlan: Annotated[int | None, Form()] = None,
        allow_kinds: Annotated[str, Form()] = "",
        allow_owners: Annotated[str, Form()] = "",
        auto_block_unknown: Annotated[bool, Form()] = False,
        block_wrong_ssid: Annotated[bool, Form()] = False,
        description: Annotated[str, Form()] = "",
        create: Annotated[bool, Form()] = False,
    ) -> dict[str, Any]:
        if not ssid.strip() or len(ssid) > 64:
            raise HTTPException(400, "Enter the network name, up to 64 characters.")
        async with session_scope() as session:
            if create and await get_policy(session, ssid):
                raise HTTPException(409, "That network already has a policy.")
            policy = await upsert_policy(
                session,
                ssid=ssid,
                internal_name=internal_name,
                vlan=vlan,
                allow_kinds=[s.strip() for s in allow_kinds.split(",") if s.strip()],
                allow_owners=[s.strip() for s in allow_owners.split(",") if s.strip()],
                auto_block_unknown=auto_block_unknown,
                block_wrong_ssid=block_wrong_ssid,
                description=description,
            )
        log.info("ui.policy.saved", ssid=policy.ssid, by=guard.current_user(request).id)
        return {"ssid": policy.ssid, "ok": True}

    @app.delete("/policies/{ssid:path}", dependencies=[Depends(guard.require_admin)])
    async def delete_policy(ssid: str, request: Request) -> dict[str, bool]:
        async with session_scope() as session:
            policy = await get_policy(session, ssid)
            if policy is None:
                raise HTTPException(404, "That policy was already deleted.")
            await session.delete(policy)
        log.info("ui.policy.deleted", ssid=ssid, by=guard.current_user(request).id)
        return {"ok": True}

    # ----- Export / Import ----------------------------------------------

    @app.get("/export", response_class=FileResponse)
    async def export_db(request: Request) -> FileResponse:
        """Stream a consistent SQLite snapshot to the browser."""

        guard.require_admin(request)

        from netwatch.db.backup import export_snapshot

        folder = Path(tempfile.mkdtemp(prefix="netwatch-export-"))
        timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        snapshot = folder / f"netwatch-{timestamp}.db"
        try:
            await export_snapshot(settings, snapshot)
        except Exception as exc:
            shutil.rmtree(folder, ignore_errors=True)
            log.warning("ui.export.failed", error=repr(exc))
            raise HTTPException(500, "The database could not be exported. See Logs.") from exc

        log.info("ui.export", by=guard.current_user(request).id)
        return FileResponse(
            path=snapshot,
            filename=snapshot.name,
            media_type="application/vnd.sqlite3",
            background=BackgroundTask(shutil.rmtree, folder, ignore_errors=True),
        )

    @app.post("/import")
    async def import_db(
        request: Request,
        snapshot: Annotated[UploadFile, File()],
        confirm: Annotated[str, Form()] = "",
        current_password: Annotated[str, Form()] = "",
    ) -> dict[str, bool]:
        """Replace the live DB with the uploaded snapshot.

        Requires `confirm=REPLACE` form field to guard against accidental clicks,
        and the admin's own password, because the snapshot brings its own admins.
        """

        from netwatch.db.backup import restore_snapshot

        guard.require_admin(request)
        if confirm != "REPLACE":
            raise HTTPException(400, "Type REPLACE to confirm.")
        await guard.confirm_password(request, current_password)

        folder = Path(tempfile.mkdtemp(prefix="netwatch-import-"))
        upload = folder / "uploaded.db"
        supervisor = getattr(request.app.state, "supervisor", None)
        try:
            with upload.open("wb") as fh:
                while chunk := await snapshot.read(1 << 20):
                    fh.write(chunk)
            if supervisor is not None:
                await supervisor.pause_all()
            await restore_snapshot(settings, upload)
            log.info("ui.import", by=guard.current_user(request).id)
        except ValueError as exc:
            log.warning("ui.import.rejected", error=str(exc))
            raise HTTPException(400, str(exc)) from exc
        except Exception as exc:
            log.error("ui.import.failed", error=repr(exc))
            raise HTTPException(500, "The database could not be imported. See Logs.") from exc
        finally:
            shutil.rmtree(folder, ignore_errors=True)
            if supervisor is not None:
                await supervisor.restart_all()
        return {"ok": True}

    # ----- Debug API -------------------------------------------------------

    @app.get("/api/debug", response_class=JSONResponse)
    async def debug_api(request: Request, key: str = "") -> JSONResponse:
        from sqlalchemy import select
        from sqlalchemy.orm import selectinload

        from netwatch.db.models import Action, Policy, Sighting

        stored_key = settings.api_key
        # Prefer the header: query strings end up in proxy logs and history.
        supplied = request.headers.get("X-API-Key") or key
        if not stored_key or not hmac.compare_digest(supplied.encode(), stored_key.encode()):
            log.warning("debug_api.refused", address=guard.client_address(request))
            raise HTTPException(401, "invalid or missing API key")

        mac_filter = normalize_mac(request.query_params.get("mac", ""))
        try:
            limit = max(1, min(int(request.query_params.get("limit", "100")), 500))
        except ValueError as exc:
            raise HTTPException(400, "limit must be a number") from exc

        async with session_scope() as session:
            recent = select(Action).order_by(Action.created_at.desc()).limit(limit)
            seen = (
                select(Sighting)
                .options(selectinload(Sighting.device))
                .order_by(Sighting.observed_at.desc())
                .limit(limit)
            )
            known = select(Device).order_by(Device.updated_at.desc())
            if mac_filter:
                recent = recent.where(Action.mac == mac_filter)
                seen = seen.where(Sighting.mac == mac_filter)
                known = known.where(Device.mac == mac_filter)
            actions = (await session.scalars(recent)).all()
            sightings = (await session.scalars(seen)).all()
            devices = (await session.scalars(known)).all()
            policies = (await session.scalars(select(Policy).order_by(Policy.ssid))).all()

        return JSONResponse(
            {
                "enforcement_enabled": settings.enforcement_enabled,
                "filter": {"mac": mac_filter or None, "limit": limit},
                "devices": [
                    {
                        "mac": d.mac,
                        "name": d.name,
                        "status": d.status,
                        "kind": d.kind,
                        "owner": d.owner,
                        "allowed_ssids": d.allowed_ssids,
                        "denied_ssids": d.denied_ssids,
                        "controller_blocked": d.controller_blocked,
                        "remembered": d.remembered,
                        "connection_type": d.connection_type,
                        "is_online": d.is_online,
                        "last_ssid": d.last_ssid,
                        "last_seen_at": d.last_seen_at.isoformat() if d.last_seen_at else None,
                        "updated_at": d.updated_at.isoformat() if d.updated_at else None,
                    }
                    for d in devices
                ],
                "actions": [
                    {
                        "id": a.id,
                        "mac": a.mac,
                        "ssid": a.ssid,
                        "kind": a.kind,
                        "result": a.result,
                        "reason": a.reason,
                        "context": a.context,
                        "created_at": a.created_at.isoformat() if a.created_at else None,
                    }
                    for a in actions
                ],
                "sightings": [
                    {
                        "id": s.id,
                        "mac": s.mac,
                        "device_name": s.device.name if s.device else None,
                        "device_status": s.device.status if s.device else None,
                        "event": s.event,
                        "ssid": s.ssid,
                        "ip": s.ip,
                        "ap_mac": s.ap_mac,
                        "rssi": s.rssi,
                        "observed_at": s.observed_at.isoformat() if s.observed_at else None,
                    }
                    for s in sightings
                ],
                "policies": [
                    {
                        "ssid": p.ssid,
                        "auto_block_unknown": p.auto_block_unknown,
                        "allow_kinds": p.allow_kinds,
                        "allow_owners": p.allow_owners,
                    }
                    for p in policies
                ],
            }
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _change_access(request: Request, mac: str, action: str, **kwargs: Any) -> None:
    try:
        request.state.controller_ok = await change_access(
            request.app.state.settings, mac, action, source="web", **kwargs
        )
    except LookupError as exc:
        raise HTTPException(404, "Device not found") from exc
    log.info(
        "ui.device.access_changed",
        mac=normalize_mac(mac),
        action=action,
        by=guard.current_user(request).id,
    )
