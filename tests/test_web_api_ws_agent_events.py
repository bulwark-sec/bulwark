"""End-to-end: AgentLoop-shaped event published from a worker thread
reaches a connected WebSocket client through the bus + publisher."""

import threading

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app


def test_publisher_available_after_lifespan() -> None:
    app = create_app()
    with TestClient(app):
        assert hasattr(app.state, "publisher")


def test_event_from_worker_thread_arrives_on_ws() -> None:
    app = create_app()
    with (
        TestClient(app) as client,
        client.websocket_connect("/ws/events") as ws,
    ):
        ws.receive_json()  # drain the "subscribed" hello

        publisher = app.state.publisher
        thread = threading.Thread(
            target=lambda: publisher(
                {"type": "tool.call", "name": "recon", "step": 3}
            )
        )
        thread.start()
        thread.join(timeout=2.0)
        assert not thread.is_alive()

        event = ws.receive_json()
    assert {k: v for k, v in event.items() if k != "seq"} == {
        "type": "tool.call", "name": "recon", "step": 3
    }
