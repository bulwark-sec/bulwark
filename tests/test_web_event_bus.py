"""Async unit tests for the in-process EventBus used by /ws/events."""

import asyncio
from typing import Any

from hellhound.web.api.event_bus import EventBus


def _without_seq(event: dict[str, Any]) -> dict[str, Any]:
    """Drop the server-stamped seq so tests can compare the payload itself."""
    return {k: v for k, v in event.items() if k != "seq"}


async def test_subscriber_receives_published_event() -> None:
    bus = EventBus()
    queue = await bus.subscribe()

    await bus.publish({"type": "tool.call", "name": "recon"})

    event = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert _without_seq(event) == {"type": "tool.call", "name": "recon"}


async def test_publish_fans_out_to_all_subscribers() -> None:
    bus = EventBus()
    q_a = await bus.subscribe()
    q_b = await bus.subscribe()

    await bus.publish({"type": "step.start", "step": 1})

    a = await asyncio.wait_for(q_a.get(), timeout=1.0)
    b = await asyncio.wait_for(q_b.get(), timeout=1.0)
    assert _without_seq(a) == {"type": "step.start", "step": 1}
    assert _without_seq(b) == {"type": "step.start", "step": 1}
    # Both subscribers see the SAME server-assigned seq for one publish.
    assert a["seq"] == b["seq"]


async def test_publish_stamps_monotonic_seq() -> None:
    """Every published event carries a server-assigned, strictly increasing
    seq so a reconnecting client can dedup the replayed backlog. (4A.)"""
    bus = EventBus()
    queue = await bus.subscribe()
    await bus.publish({"type": "a"})
    await bus.publish({"type": "b"})
    first = await asyncio.wait_for(queue.get(), timeout=1.0)
    second = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert first["seq"] == 0
    assert second["seq"] == 1


async def test_unsubscribed_queue_does_not_receive() -> None:
    bus = EventBus()
    queue = await bus.subscribe()
    await bus.unsubscribe(queue)

    await bus.publish({"type": "ignored"})

    assert queue.empty()


async def test_publish_with_no_subscribers_is_a_noop() -> None:
    bus = EventBus()
    await bus.publish({"type": "noop"})
    # If no exception raised and we reach here, the no-op behavior is correct.


async def test_subscriber_count_reflects_active_subscribers() -> None:
    bus = EventBus()
    assert bus.subscriber_count == 0

    q = await bus.subscribe()
    assert bus.subscriber_count == 1

    await bus.subscribe()
    assert bus.subscriber_count == 2

    await bus.unsubscribe(q)
    assert bus.subscriber_count == 1


# --- backlog replay (regression: WS reconnects mid-engagement) -------


async def test_late_subscriber_gets_recent_backlog() -> None:
    """A subscriber that joins after some events were published must
    receive the recent backlog. Without this, a WS reconnect mid-demo
    loses every event published during the gap — which is what made
    the demo timeline visually stop at chain.hypothesis."""
    bus = EventBus(backlog=10)
    await bus.publish({"type": "step.start", "step": 1})
    await bus.publish({"type": "tool.call", "step": 1, "name": "recon"})
    await bus.publish({"type": "chain.hypothesis", "step": 3})

    queue = await bus.subscribe()
    received = [await asyncio.wait_for(queue.get(), 1.0) for _ in range(3)]
    assert [e["type"] for e in received] == [
        "step.start", "tool.call", "chain.hypothesis",
    ]


async def test_backlog_is_capped() -> None:
    """Backlog must drop oldest when full so memory doesn't grow
    unbounded across a long-running engagement."""
    bus = EventBus(backlog=3)
    for i in range(10):
        await bus.publish({"type": "x", "i": i})
    queue = await bus.subscribe()
    received = [await asyncio.wait_for(queue.get(), 1.0) for _ in range(3)]
    assert [e["i"] for e in received] == [7, 8, 9]


async def test_backlog_replay_does_not_skip_live_events() -> None:
    """After draining the backlog, the subscriber must keep receiving
    newly-published events."""
    bus = EventBus(backlog=5)
    await bus.publish({"type": "old"})
    queue = await bus.subscribe()
    # drain the backlog
    assert (await asyncio.wait_for(queue.get(), 1.0))["type"] == "old"
    # new event arrives later
    await bus.publish({"type": "new"})
    assert (await asyncio.wait_for(queue.get(), 1.0))["type"] == "new"


async def test_backlog_disabled_when_size_zero() -> None:
    """Default behavior (no backlog kwarg) keeps the original "live only"
    semantics so the existing pub/sub tests still pass."""
    bus = EventBus()  # default = 0
    await bus.publish({"type": "before"})
    queue = await bus.subscribe()
    assert queue.empty()


# --- H2: subscriber queue must be bounded (stuck/dead consumer) -------


async def test_subscriber_queue_is_bounded_for_stuck_consumer() -> None:
    """A subscriber that never drains its queue must not grow unbounded.
    Regression for the v5.5-audit H2: ws_events parks on queue.get(), so a
    client that disconnects during an idle gap left its (unbounded) queue
    accumulating every published event. Publish far past the cap → the queue
    stays bounded (oldest dropped), and the newest event is retained."""
    from hellhound.web.api.event_bus import _SUBSCRIBER_QUEUE_MAXSIZE

    bus = EventBus()
    queue = await bus.subscribe()
    for i in range(_SUBSCRIBER_QUEUE_MAXSIZE + 100):
        await bus.publish({"type": "x", "i": i})

    assert queue.qsize() <= _SUBSCRIBER_QUEUE_MAXSIZE
    # The most recent event is still queued — we drop oldest, not newest.
    drained = [queue.get_nowait()["i"] for _ in range(queue.qsize())]
    assert drained[-1] == _SUBSCRIBER_QUEUE_MAXSIZE + 99
