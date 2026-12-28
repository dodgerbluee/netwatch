"""Stateful synthetic UniFi Legacy Network API for verification without a controller."""

from __future__ import annotations

import json
from copy import deepcopy
from typing import TYPE_CHECKING, Any

import httpx

if TYPE_CHECKING:
    from netwatch.unifi.client import UnifiClient


class Controller:
    def __init__(self) -> None:
        self.active: list[dict[str, Any]] = []
        self.users: dict[str, dict[str, Any]] = {}
        self.wlans: dict[str, dict[str, Any]] = {}
        self.commands: list[dict[str, Any]] = []
        self.reject: str | None = None
        self.ignore_wlan_writes = False

    def wlan(self, name: str, entries: list[str], *, policy: str = "deny") -> None:
        self.wlans[name] = {
            "_id": str(len(self.wlans) + 1),
            "name": name,
            "mac_filter_list": entries,
            "mac_filter_enabled": bool(entries),
            "mac_filter_policy": policy,
        }

    async def enter(self, client: UnifiClient) -> UnifiClient:
        client._client = httpx.AsyncClient(
            base_url="http://controller.test", transport=httpx.MockTransport(self.handle)
        )
        await client._login()
        return client

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        data: list[dict[str, Any]] = []
        if path == "/api/auth/login":
            return httpx.Response(200, headers={"x-csrf-token": "test-csrf"})
        assert request.headers["x-csrf-token"] == "test-csrf"
        if path.endswith("/rest/user"):
            data = list(self.users.values())
        elif path.endswith("/rest/wlanconf"):
            data = list(self.wlans.values())
        elif path.endswith("/stat/sta"):
            data = self.active
        elif request.method == "PUT" and "/rest/wlanconf/" in path:
            payload = json.loads(request.content)
            wlan_id = path.rsplit("/", 1)[1]
            name = next(name for name, wlan in self.wlans.items() if wlan["_id"] == wlan_id)
            self.commands.append({"cmd": "wlan", "name": name, **payload})
            if self.reject == "wlan":
                return httpx.Response(200, json={"meta": {"rc": "error"}})
            if not self.ignore_wlan_writes:
                self.wlans[name].update(payload)
        elif path.endswith("/cmd/stamgr"):
            payload = json.loads(request.content)
            self.commands.append(payload)
            if self.reject == payload["cmd"]:
                return httpx.Response(200, json={"meta": {"rc": "error"}})
            if user := self.users.get(payload["mac"]):
                if payload["cmd"] == "block-sta":
                    user["blocked"] = True
                else:
                    user.pop("blocked", None)
        else:
            raise AssertionError(path)
        return httpx.Response(200, json={"meta": {"rc": "ok"}, "data": deepcopy(data)})
