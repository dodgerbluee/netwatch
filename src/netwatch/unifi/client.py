"""UniFi OS REST + WebSocket client.

Handles:
  - Session login (UniFi OS unifies the auth across applications: the
    Network application sits behind /proxy/network/).
  - Listing currently associated clients (used for bootstrap + reconcile).
  - Block / unblock client via the stamgr cmd endpoint.
  - WebSocket subscription to live events (/proxy/network/wss/s/<site>/events).

The client tolerates self-signed certs by default and automatically
re-authenticates on 401.
"""

from __future__ import annotations

import asyncio
import json
import ssl
from collections.abc import AsyncIterator
from typing import Any

import httpx
import websockets

from netwatch.config import UniFiConfig
from netwatch.logging import get_logger
from netwatch.mac import normalize_mac

log = get_logger(__name__)

WS_BACKOFF_INITIAL = 2.0
WS_BACKOFF_MAX = 60.0


class UnifiAuthError(RuntimeError):
    pass


class UnifiClient:
    """Thin async wrapper around the UniFi OS HTTP + WS APIs."""

    def __init__(self, settings: UniFiConfig) -> None:
        self._settings = settings
        self._client: httpx.AsyncClient | None = None
        self._csrf: str | None = None

    # ----- lifecycle -----------------------------------------------------

    async def __aenter__(self) -> UnifiClient:
        self._client = httpx.AsyncClient(
            base_url=self._settings.host,
            verify=self._settings.verify_tls,
            timeout=httpx.Timeout(15.0, connect=5.0),
            follow_redirects=True,
        )
        try:
            await self._login()
        except BaseException:
            await self._client.aclose()
            raise
        return self

    async def __aexit__(self, *_: object) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # ----- auth ----------------------------------------------------------

    async def _login(self) -> None:
        assert self._client is not None
        resp = await self._client.post(
            "/api/auth/login",
            json={
                "username": self._settings.username,
                "password": self._settings.password,
                "remember": True,
            },
        )
        if resp.status_code != 200:
            raise UnifiAuthError(
                f"UniFi login failed ({resp.status_code}): {resp.text[:200]}"
            )
        # UDM-Pro requires the CSRF token on subsequent state-changing calls.
        self._csrf = resp.headers.get("X-CSRF-Token") or resp.headers.get("x-csrf-token")
        log.info("unifi.login.ok", host=self._settings.host)

    def _headers(self) -> dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self._csrf:
            h["X-CSRF-Token"] = self._csrf
        return h

    # ----- REST: clients -------------------------------------------------

    async def list_active_clients(self) -> list[dict[str, Any]]:
        """Currently associated stations on the configured site."""

        data = await self._get(f"/proxy/network/api/s/{self._settings.site}/stat/sta")
        return list(data.get("data", []))

    async def list_known_clients(self) -> list[dict[str, Any]]:
        """All ever-known clients (UniFi-side identity DB)."""

        data = await self._get(
            f"/proxy/network/api/s/{self._settings.site}/rest/user"
        )
        return list(data.get("data", []))

    # ----- REST: rename --------------------------------------------------

    async def rename_client(self, mac: str, name: str) -> bool:
        """Set the friendly name (alias) for a client in UniFi."""
        users = await self.list_known_clients()
        user_id = None
        mac = normalize_mac(mac)
        for u in users:
            if normalize_mac(u.get("mac") or "") == mac:
                user_id = u.get("_id")
                break
        if not user_id:
            log.warning("unifi.rename.not_found", mac=mac)
            return False
        return await self._put(
            f"/proxy/network/api/s/{self._settings.site}/rest/user/{user_id}",
            json={"name": name},
        )

    # ----- REST: WLAN MAC filtering --------------------------------------

    async def list_wlans(self) -> list[dict[str, Any]]:
        data = await self._get(
            f"/proxy/network/api/s/{self._settings.site}/rest/wlanconf"
        )
        return list(data.get("data", []))

    async def _update_wlan_deny_list(
        self, wlan_id: str, mac_list: list[str], current_policy: str
    ) -> bool:
        payload: dict[str, Any] = {"mac_filter_list": mac_list}
        if mac_list:
            payload["mac_filter_enabled"] = True
            payload["mac_filter_policy"] = "deny"
        else:
            # Only disable filtering if the policy was 'deny' (set by us).
            # If it was 'allow' (set manually), leave it alone.
            if current_policy == "deny":
                payload["mac_filter_enabled"] = False
        return await self._put(
            f"/proxy/network/api/s/{self._settings.site}/rest/wlanconf/{wlan_id}",
            json=payload,
        )

    async def enforce_ssid_restrictions(
        self, mac: str, denied_ssids: set[str], *, only_ssid: str | None = None,
        required_allow: set[str] | None = None, required_deny: set[str] | None = None,
    ) -> None:
        """Reconcile one MAC while preserving other entries and manual allow-lists."""
        mac = normalize_mac(mac)
        wlans = await self.list_wlans()
        if only_ssid is not None:
            wlans = [wlan for wlan in wlans if wlan.get("name") == only_ssid]
            if not wlans:
                raise RuntimeError("UniFi did not return the requested WLAN")
        names = {wlan.get("name") for wlan in wlans}
        if ((required_deny or set()) | (required_allow or set())) - names:
            raise RuntimeError("UniFi did not return one or more explicitly configured WLANs")
        expected: dict[str, bool] = {}
        for wlan in wlans:
            wlan_id = wlan["_id"]
            name = wlan.get("name") or ""
            entries = list(wlan.get("mac_filter_list") or [])
            present = any(normalize_mac(entry) == mac for entry in entries)
            policy = wlan.get("mac_filter_policy", "deny")
            enabled = wlan.get("mac_filter_enabled", False)
            deny = name in denied_ssids
            if policy == "allow":
                conflict = (
                    deny and (only_ssid is not None or name in (required_deny or set()))
                    and (not enabled or present)
                ) or (not deny and name in (required_allow or set()) and enabled and not present)
                if conflict:
                    raise RuntimeError(f"UniFi allow-list controls access to {name}")
                continue
            if policy != "deny":
                raise RuntimeError(f"Unsupported UniFi MAC filter policy for {name}")
            if deny:
                if not present:
                    entries.append(mac)
                if not present or not enabled:
                    if not await self._update_wlan_deny_list(wlan_id, entries, policy):
                        raise RuntimeError(f"UniFi rejected the WLAN restriction for {name}")
                    expected[wlan_id] = True
            elif present:
                entries = [entry for entry in entries if normalize_mac(entry) != mac]
                if enabled:
                    ok = await self._update_wlan_deny_list(wlan_id, entries, policy)
                else:
                    ok = await self._put(
                        f"/proxy/network/api/s/{self._settings.site}/rest/wlanconf/{wlan_id}",
                        json={"mac_filter_list": entries},
                    )
                if not ok:
                    raise RuntimeError(f"UniFi rejected removal from the WLAN deny-list for {name}")
                expected[wlan_id] = False

        if expected:
            for delay in (0, 0.2, 0.5):
                await asyncio.sleep(delay)
                observed = {wlan["_id"]: wlan for wlan in await self.list_wlans()}
                if all(
                    wlan_id in observed and self._wlan_matches(observed[wlan_id], mac, deny)
                    for wlan_id, deny in expected.items()
                ):
                    return
            raise RuntimeError("UniFi WLAN changes could not be verified")

    @staticmethod
    def _wlan_matches(wlan: dict[str, Any], mac: str, deny: bool) -> bool:
        if wlan.get("mac_filter_policy", "deny") != "deny":
            return False
        present = any(normalize_mac(entry) == mac for entry in wlan.get("mac_filter_list") or [])
        return present == deny and (not deny or bool(wlan.get("mac_filter_enabled")))

    # ----- REST: block / unblock ----------------------------------------

    async def block_client(self, mac: str) -> bool:
        return await self._stamgr_cmd("block-sta", normalize_mac(mac))

    async def unblock_client(self, mac: str) -> bool:
        return await self._stamgr_cmd("unblock-sta", normalize_mac(mac))

    async def _stamgr_cmd(self, cmd: str, mac: str) -> bool:
        ok = await self._post(
            f"/proxy/network/api/s/{self._settings.site}/cmd/stamgr",
            json={"cmd": cmd, "mac": normalize_mac(mac)},
        )
        log.info("unifi.stamgr", cmd=cmd, mac=mac, ok=ok)
        if not ok:
            return False
        expected = cmd == "block-sta"
        for delay in (0, 0.2, 0.5):
            await asyncio.sleep(delay)
            users = await self.list_known_clients()
            blocked = observed_block_states(users).get(mac)
            if blocked == expected:
                return True
        return False

    # ----- WebSocket: events --------------------------------------------

    async def stream_events(self) -> AsyncIterator[dict[str, Any]]:
        """Yield raw events as dicts forever, reconnecting on disconnect."""

        if self._client is None:
            raise RuntimeError("use as async context manager")

        ssl_ctx: ssl.SSLContext | bool
        if self._settings.verify_tls:
            ssl_ctx = ssl.create_default_context()
        else:
            ssl_ctx = ssl._create_unverified_context()  # noqa: S323  self-signed UDM

        ws_url = (
            self._settings.host.replace("https://", "wss://").replace("http://", "ws://")
            + f"/proxy/network/wss/s/{self._settings.site}/events"
        )
        backoff = WS_BACKOFF_INITIAL
        needs_login = False
        while True:
            try:
                if needs_login:
                    # The session cookie may have expired since the last
                    # handshake; reusing it would fail on every retry.
                    await self._login()
                    needs_login = False
                log.info("unifi.ws.connecting", url=ws_url)
                async with websockets.connect(
                    ws_url,
                    additional_headers=self._ws_headers(),
                    ssl=ssl_ctx if ws_url.startswith("wss://") else None,
                    ping_interval=25,
                    ping_timeout=20,
                    max_size=2_000_000,
                ) as ws:
                    log.info("unifi.ws.connected")
                    async for raw in ws:
                        backoff = WS_BACKOFF_INITIAL
                        for item in _event_items(raw):
                            yield item
                # Iteration simply ends when the controller closes cleanly
                # (e.g. a restart). That is still a disconnect.
                log.warning("unifi.ws.closed", retry_in=backoff)
            except Exception as exc:  # noqa: BLE001
                log.warning("unifi.ws.failed", error=repr(exc), retry_in=backoff)
            needs_login = True
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, WS_BACKOFF_MAX)

    def _ws_headers(self) -> dict[str, str]:
        """The WS handshake needs the cookies httpx got from the login call."""
        assert self._client is not None
        headers = {
            "Cookie": "; ".join(f"{c.name}={c.value}" for c in self._client.cookies.jar)
        }
        if self._csrf:
            headers["X-CSRF-Token"] = self._csrf
        return headers

    # ----- internals -----------------------------------------------------

    async def _get(self, path: str) -> dict[str, Any]:
        assert self._client is not None
        resp = await self._client.get(path, headers=self._headers())
        if resp.status_code == 401:
            await self._login()
            resp = await self._client.get(path, headers=self._headers())
        resp.raise_for_status()
        payload = self._network_payload(resp)
        if not isinstance(payload.get("data"), list) or not all(
            isinstance(row, dict) for row in payload["data"]
        ):
            raise RuntimeError("UniFi response omitted its data list")
        return payload

    async def _put(self, path: str, *, json: dict[str, Any]) -> bool:
        assert self._client is not None
        resp = await self._client.put(path, headers=self._headers(), json=json)
        if resp.status_code == 401:
            await self._login()
            resp = await self._client.put(path, headers=self._headers(), json=json)
        try:
            self._network_payload(resp)
        except (ValueError, RuntimeError) as exc:
            log.warning("unifi.put.failed", path=path, status=resp.status_code, error=str(exc))
            return False
        return True

    async def _post(self, path: str, *, json: dict[str, Any]) -> bool:
        assert self._client is not None
        resp = await self._client.post(path, headers=self._headers(), json=json)
        if resp.status_code == 401:
            await self._login()
            resp = await self._client.post(path, headers=self._headers(), json=json)
        try:
            self._network_payload(resp)
        except (ValueError, RuntimeError) as exc:
            log.warning("unifi.post.failed", path=path, status=resp.status_code, error=str(exc))
            return False
        return True


    @staticmethod
    def _network_payload(response: httpx.Response) -> dict[str, Any]:
        if not response.is_success:
            raise RuntimeError("UniFi HTTP request failed")
        payload = response.json()
        meta = payload.get("meta") if isinstance(payload, dict) else None
        if not isinstance(payload, dict) or not isinstance(meta, dict) or meta.get("rc") != "ok":
            raise RuntimeError("UniFi did not acknowledge the request")
        return payload


def _event_items(raw: str | bytes) -> list[dict[str, Any]]:
    """Unwrap one WS frame; events arrive as {"meta": {...}, "data": [...]}."""
    try:
        msg: Any = json.loads(raw)
    except ValueError:
        return []
    if not isinstance(msg, dict):
        return []
    if "data" not in msg:
        return [msg]
    data = msg["data"]
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def observed_block_states(users: list[dict[str, Any]]) -> dict[str, bool]:
    """Parse UniFi's client rows, where the blocked flag may be omitted when clear."""
    states: dict[str, bool] = {}
    for user in users:
        mac = normalize_mac(user.get("mac") or "")
        blocked = user.get("blocked", False)
        if mac and isinstance(blocked, bool):
            # A positive block wins if a controller returns duplicate identities.
            states[mac] = blocked or states.get(mac, False)
    return states
