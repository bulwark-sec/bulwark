"""EventBusPublisher: sync, thread-safe bridge from AgentLoop.on_event to the bus."""

import asyncio
import threading

from hellhound.web.api.event_bus import EventBus, EventBusPublisher


async def test_publisher_schedules_publish_on_target_loop() -> None:
    bus = EventBus()
    queue = await bus.subscribe()
    loop = asyncio.get_running_loop()
    publisher = EventBusPublisher(bus, loop)

    publisher({"type": "tool.call", "name": "recon"})

    event = await asyncio.wait_for(queue.get(), timeout=1.0)
    assert event["type"] == "tool.call"
    assert event["name"] == "recon"


async def test_publisher_from_other_thread_reaches_subscriber() -> None:
    bus = EventBus()
    queue = await bus.subscribe()
    loop = asyncio.get_running_loop()
    publisher = EventBusPublisher(bus, loop)

    thread = threading.Thread(
        target=lambda: publisher({"type": "from_thread", "step": 7})
    )
    thread.start()
    thread.join(timeout=2.0)
    assert not thread.is_alive()

    event = await asyncio.wait_for(queue.get(), timeout=2.0)
    assert event["type"] == "from_thread"
    assert event["step"] == 7


def test_publisher_is_silent_when_loop_is_closed() -> None:
    """M1: the agent worker (a daemon thread) can fire an event AFTER the
    server event loop has shut down. run_coroutine_threadsafe raises on a
    closed loop, which would crash the worker mid-emit. The publisher must
    swallow it instead."""
    bus = EventBus()
    loop = asyncio.new_event_loop()
    loop.close()
    publisher = EventBusPublisher(bus, loop)

    publisher({"type": "late", "step": 99})  # must not raise
