"""In-process pub/sub bus that fans `AgentLoop` events out to WebSocket clients.

Each subscriber owns its own asyncio.Queue; publish writes the event into
every active queue. With ``backlog > 0`` the bus also keeps the last N
published events in a ring and replays them to any new subscriber — this
covers the (very real) case of a browser WS that reconnects mid-engagement
and would otherwise miss every event published during the gap. ``backlog=0``
preserves the original "live-only" behavior."""

import asyncio
import contextlib
from collections import deque
from typing import Any

# Each subscriber queue is bounded so a stuck or silently-disconnected
# consumer (ws_events parks on queue.get() and only notices a dead socket on
# the next send) can never grow it without limit. Comfortably above the
# frontend's 2000-event buffer so healthy bursts are never dropped. (H2.)
_SUBSCRIBER_QUEUE_MAXSIZE = 4096


class EventBus:
    def __init__(self, *, backlog: int = 0) -> None:
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._backlog: deque[dict[str, Any]] = deque(maxlen=backlog) if backlog > 0 else deque(maxlen=0)
        # Monotonic server-assigned sequence number stamped on every published
        # event. The backlog stores the stamped copy, so a reconnecting client
        # sees the SAME seq on replay and can dedup — fixes the timeline
        # double-counting on WS reconnect. (frontend 4A.)
        self._next_seq = 0

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    async def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(
            maxsize=_SUBSCRIBER_QUEUE_MAXSIZE
        )
        for event in self._backlog:
            await queue.put(event)
        self._subscribers.add(queue)
        return queue

    async def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(queue)

    async def publish(self, event: dict[str, Any]) -> None:
        # Stamp a monotonic seq on a COPY (caller's dict is left untouched) so
        # the backlog and every subscriber see the same stable id.
        stamped = {**event, "seq": self._next_seq}
        self._next_seq += 1
        self._backlog.append(stamped)
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(stamped)
            except asyncio.QueueFull:
                # Stuck/dead consumer — drop its oldest event to bound memory
                # and keep the live stream flowing for everyone else, rather
                # than blocking publish (which runs on the server event loop).
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
                with contextlib.suppress(asyncio.QueueFull):
                    queue.put_nowait(stamped)


class EventBusPublisher:
    """Thread-safe sync bridge: AgentLoop.on_event (sync, worker thread) →
    EventBus (async, server event loop). Uses run_coroutine_threadsafe so
    code in the agent worker can fire-and-forget without awaiting."""

    def __init__(self, bus: EventBus, loop: asyncio.AbstractEventLoop) -> None:
        self._bus = bus
        self._loop = loop

    def __call__(self, event: dict[str, Any]) -> None:
        # The agent worker is a daemon thread that may still emit events while
        # the server loop is tearing down. run_coroutine_threadsafe raises on a
        # closed/stopped loop, which would crash the worker mid-emit — once the
        # server is going down the event is moot, so swallow it. (M1.)
        if self._loop.is_closed():
            return
        with contextlib.suppress(RuntimeError):
            asyncio.run_coroutine_threadsafe(self._bus.publish(event), self._loop)
