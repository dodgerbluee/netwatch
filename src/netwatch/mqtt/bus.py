"""In-process pub/sub bus.

The policy engine emits "decisions" and the MQTT publisher subscribes to
them. Decoupling lets us test the engine without spinning up a real
broker, and lets a future module (e.g., OPNsense sync) hook in too.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import AsyncIterator
from dataclasses import dataclass

from netwatch.policy.rules import Decision
from netwatch.unifi.events import NetworkEvent


@dataclass(frozen=True, slots=True)
class DecisionEvent:
    event: NetworkEvent
    decision: Decision
    device_name: str = ""
    first_block: bool = False
    # True when this decision should raise a user-facing notification.
    # Cooldown-gated by the engine; the publisher fires the non-retained
    # event topic only when set.
    notify: bool = False
    blocked: bool = False


_queue: asyncio.Queue[DecisionEvent] = asyncio.Queue(maxsize=1024)


async def publish_decision(
    *,
    event: NetworkEvent,
    decision: Decision,
    device_name: str = "",
    first_block: bool = False,
    notify: bool = False,
    blocked: bool = False,
) -> None:
    """Non-blocking publish. Drops oldest if the queue overflows so we
    never stall the policy engine on a slow broker."""

    de = DecisionEvent(
        event=event,
        decision=decision,
        device_name=device_name,
        first_block=first_block,
        notify=notify,
        blocked=blocked,
    )
    try:
        _queue.put_nowait(de)
    except asyncio.QueueFull:
        with contextlib.suppress(asyncio.QueueEmpty):
            _ = _queue.get_nowait()
        _queue.put_nowait(de)


async def subscribe_decisions() -> AsyncIterator[DecisionEvent]:
    while True:
        yield await _queue.get()
