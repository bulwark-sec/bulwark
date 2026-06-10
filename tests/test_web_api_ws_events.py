"""Integration tests for the /ws/events WebSocket route."""

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app


def test_ws_events_sends_subscribed_hello_on_connect() -> None:
    app = create_app()
    client = TestClient(app)
    with client.websocket_connect("/ws/events") as ws:
        hello = ws.receive_json()
    assert hello == {"type": "subscribed"}


def test_event_bus_is_exposed_on_app_state() -> None:
    app = create_app()
    assert hasattr(app.state, "event_bus")
    assert app.state.event_bus.subscriber_count == 0


def test_ws_events_increments_then_decrements_subscriber_count() -> None:
    app = create_app()
    bus = app.state.event_bus
    client = TestClient(app)

    assert bus.subscriber_count == 0
    with client.websocket_connect("/ws/events") as ws:
        ws.receive_json()  # drain the "subscribed" hello
        assert bus.subscriber_count == 1
    assert bus.subscriber_count == 0
