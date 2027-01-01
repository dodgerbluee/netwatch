"""Every recorded sighting and event can be reached, a page at a time."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from netwatch.db.models import Action, Device, Sighting
from netwatch.db.session import session_scope
from netwatch.supervisor import purge_history
from tests.test_web_security import MAC, app, browser, login

__all__ = ["app"]

OTHER = "02:00:00:00:00:02"


async def walk(client, url):
    """Follows the pages to the end. Returns the ids in order, and how many pages there were."""
    found, before, pages = [], "", 0
    while before is not None:
        more = ("&" if "?" in url else "?") + "before=" + before
        page = (await client.get(url + more)).json()
        found += [row["id"] for row in page["items"]]
        before, pages = page["next"], pages + 1
    return found, pages


async def test_old_activity_can_be_reached(app):
    now = datetime.now(UTC)
    async with session_scope() as session:
        session.add(Device(mac=OTHER, name="100% Tablet"))
        for number in range(450):
            # Many at the same moment, and long ago.
            at = now - timedelta(days=number // 100)
            session.add(Sighting(mac=MAC, event="connected", ssid="Home", observed_at=at))
            session.add(
                Action(
                    mac=MAC if number % 3 else OTHER,
                    kind="block" if number % 2 else "notify",
                    result="ok",
                    ssid="Home" if number % 5 else "Guest",
                    created_at=at,
                )
            )
    async with browser(app) as client:
        await login(client, "viewer")
        for url in ("/api/ui/history", "/api/ui/mqtt"):
            found, pages = await walk(client, url)
            assert (len(found), len(set(found)), pages) == (450, 450, 3)
        assert len((await walk(client, f"/api/ui/history?mac={MAC}"))[0]) == 450
        assert (await walk(client, f"/api/ui/history?mac={OTHER}"))[0] == []
        for query, count in {
            "event=block": 225,
            "network=Guest": 90,
            "q=phone": 300,
            "q=100%25": 150,
            "q=0%250": 0,
            "q=00:02": 150,
            "event=block&network=Guest&q=tablet": 15,
        }.items():
            assert len((await walk(client, "/api/ui/mqtt?" + query))[0]) == count, query
        page = (await client.get("/api/ui/mqtt?event=block")).json()
        assert page["kinds"] == ["block", "notify"]
        assert page["networks"] == ["Guest", "Home"]
        for wrong in ("x", "2026-01-01_x", "_1"):
            assert (await client.get("/api/ui/history?before=" + wrong)).status_code == 400
    async with browser(app) as stranger:
        refused = await stranger.get("/api/ui/mqtt", headers={"Accept": "application/json"})
        assert refused.status_code == 401


async def test_only_history_past_its_time_is_deleted(app):
    now = datetime.now(UTC)
    async with session_scope() as session:
        for days in (0, 89, 91, 364, 366):
            at = now - timedelta(days=days)
            session.add(Sighting(mac=MAC, event="connected", ssid=str(days), observed_at=at))
            session.add(Action(mac=MAC, kind="block", result="ok", ssid=str(days), created_at=at))
        # More than one step.
        long_ago = now - timedelta(days=400)
        session.add_all(
            Sighting(mac=MAC, event="connected", ssid="many", observed_at=long_ago)
            for _ in range(2500)
        )
    await purge_history()
    async with session_scope() as session:
        seen = await session.scalars(select(Sighting.ssid).order_by(Sighting.id))
        done = await session.scalars(select(Action.ssid).order_by(Action.id))
        assert list(seen) == ["0", "89"]
        assert list(done) == ["0", "89", "91", "364"]
        assert await session.get(Device, MAC) is not None
