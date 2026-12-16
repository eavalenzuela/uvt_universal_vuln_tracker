"""Live events reach browsers regardless of which process raised them."""

import json

import pytest

from backend import live_notifications as ln


@pytest.fixture(autouse=True)
def fresh_hub(monkeypatch):
    # Swap in an empty hub for this test only. Other test modules hold a
    # reference to the module-level hub, so it must be restored afterwards.
    monkeypatch.setattr(ln, "hub", ln.LiveNotificationHub())


def test_stream_limit_is_enforced_at_subscribe_time(app):
    # queue_generator used to be a generator function, so this never raised
    # until streaming had begun and the API's 429 path was dead code.
    with app.app_context():
        streams = [ln.queue_generator(1) for _ in range(ln.MAX_STREAMS_PER_USER)]
        with pytest.raises(ln.TooManyStreamsError):
            ln.queue_generator(1)
        assert ln.hub.stream_count(1) == ln.MAX_STREAMS_PER_USER
        del streams


def test_memory_backend_delivers_in_process(app):
    with app.app_context():
        app.config["LIVE_EVENTS_BACKEND"] = "memory"
        queue = ln.hub.subscribe(7)
        ln.publish_user_event(user_id=7, event_type="ping", payload={"a": 1})
        assert queue.get_nowait()["payload"] == {"a": 1}


def test_redis_backend_publishes_to_channel_not_locally(app, monkeypatch):
    published = []

    class FakeRedis:
        def publish(self, channel, data):
            published.append((channel, json.loads(data)))

    import redis

    monkeypatch.setattr(redis, "from_url", lambda *a, **k: FakeRedis())
    with app.app_context():
        app.config.update(LIVE_EVENTS_BACKEND="redis", REDIS_URL="redis://fake")
        queue = ln.hub.subscribe(7)
        ln.publish_user_event(user_id=7, event_type="ping")
        assert published == [(ln.LIVE_EVENTS_CHANNEL, {"user_id": 7, "event": {"type": "ping", "payload": {}}})]
        # The subscriber thread delivers it; publishing locally too would double it.
        assert queue.empty()


def test_redis_publish_failure_falls_back_to_local(app, monkeypatch):
    import redis

    def broken(*a, **k):
        raise ConnectionError("redis down")

    monkeypatch.setattr(redis, "from_url", broken)
    with app.app_context():
        app.config.update(LIVE_EVENTS_BACKEND="redis", REDIS_URL="redis://fake")
        queue = ln.hub.subscribe(7)
        ln.publish_user_event(user_id=7, event_type="ping")
        assert queue.get_nowait()["type"] == "ping"
