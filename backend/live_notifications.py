from __future__ import annotations

import json
import logging
import time
from collections import defaultdict
from datetime import datetime, timezone
from queue import Empty, Queue
from threading import Lock, Thread
from time import monotonic
from typing import Any

from flask import current_app, has_app_context

logger = logging.getLogger(__name__)

# Cross-process fan-out. The hub below lives in one process's memory, so with
# several Gunicorn workers — and with events raised inside Celery tasks (the
# notification scan) — most events never reached the browser that was
# listening. With LIVE_EVENTS_BACKEND=redis, publishers PUBLISH to this channel
# and every web process runs one subscriber thread that feeds its local hub.
LIVE_EVENTS_CHANNEL = "uvt:live-events"

_EVENT_QUEUE_TIMEOUT_SECONDS = 25

# Each open stream occupies a worker thread for its lifetime. Browsers cap
# themselves at ~6 connections per origin, so a handful per user is plenty —
# and it stops one client with many tabs from draining the pool for everyone.
#
# The hub is per worker process, so this bounds streams per user *per worker*
# (4 workers x 5 = 20 overall with the shipped Gunicorn settings). Making it
# global would need the same shared backend that cross-worker event delivery
# already wants; the per-process bound is what protects the thread pool, which
# is the point here.
MAX_STREAMS_PER_USER = 5

# Streams are closed after this long so clients reconnect. That reclaims
# threads left behind by connections a proxy dropped without telling us, and
# spreads reconnections rather than having every client re-attach at once
# after a restart.
MAX_STREAM_SECONDS = 30 * 60


class TooManyStreamsError(Exception):
    """Raised when a user already holds the maximum number of open streams."""


class LiveNotificationHub:
    def __init__(self) -> None:
        self._lock = Lock()
        self._subscribers: dict[int, set[Queue[dict[str, Any] | None]]] = defaultdict(set)

    def subscribe(self, user_id: int) -> Queue[dict[str, Any] | None]:
        queue: Queue[dict[str, Any] | None] = Queue()
        with self._lock:
            if len(self._subscribers.get(user_id, ())) >= MAX_STREAMS_PER_USER:
                raise TooManyStreamsError(
                    f"At most {MAX_STREAMS_PER_USER} live notification streams per user"
                )
            self._subscribers[user_id].add(queue)
        return queue

    def stream_count(self, user_id: int) -> int:
        with self._lock:
            return len(self._subscribers.get(user_id, ()))

    def unsubscribe(self, user_id: int, queue: Queue[dict[str, Any] | None]) -> None:
        with self._lock:
            queues = self._subscribers.get(user_id)
            if not queues:
                return
            queues.discard(queue)
            if not queues:
                self._subscribers.pop(user_id, None)

    def publish(self, user_id: int, event: dict[str, Any]) -> None:
        payload = dict(event)
        # isoformat() already emits the "+00:00" offset for aware datetimes;
        # appending "Z" produced a malformed "...+00:00Z". Normalize to a single
        # "Z" designator instead.
        payload.setdefault("sent_at", datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))
        with self._lock:
            queues = list(self._subscribers.get(user_id, ()))
        for queue in queues:
            queue.put(payload)


hub = LiveNotificationHub()

_listener_lock = Lock()
_listener_started_for: str | None = None


def _redis_backend_url() -> str | None:
    if not has_app_context():
        return None
    if current_app.config.get("LIVE_EVENTS_BACKEND") != "redis":
        return None
    return current_app.config.get("REDIS_URL") or None


def publish_user_event(*, user_id: int, event_type: str, payload: dict[str, Any] | None = None) -> None:
    event = {"type": event_type, "payload": payload or {}}
    url = _redis_backend_url()
    if url:
        try:
            import redis as redis_lib
            redis_lib.from_url(url, socket_timeout=2).publish(
                LIVE_EVENTS_CHANNEL, json.dumps({"user_id": user_id, "event": event}),
            )
            return
        except Exception:
            # Degrade to same-process delivery rather than dropping the event.
            logger.warning("Live event publish to Redis failed; delivering locally only", exc_info=True)
    hub.publish(user_id, event)


def _listen_forever(url: str) -> None:
    import redis as redis_lib

    while True:
        try:
            pubsub = redis_lib.from_url(url).pubsub(ignore_subscribe_messages=True)
            pubsub.subscribe(LIVE_EVENTS_CHANNEL)
            for message in pubsub.listen():
                try:
                    data = json.loads(message["data"])
                    hub.publish(int(data["user_id"]), data["event"])
                except (KeyError, TypeError, ValueError):
                    logger.warning("Ignoring malformed live event message")
        except Exception:
            logger.warning("Live event subscriber lost Redis; reconnecting", exc_info=True)
            time.sleep(2)


def ensure_redis_listener() -> None:
    """Start this process's Redis subscriber thread, once (lazily, so it starts
    after Gunicorn forks rather than in the master)."""
    global _listener_started_for
    url = _redis_backend_url()
    if not url or _listener_started_for == url:
        return
    with _listener_lock:
        if _listener_started_for == url:
            return
        Thread(target=_listen_forever, args=(url,), name="uvt-live-events", daemon=True).start()
        _listener_started_for = url


def queue_generator(user_id: int):
    """Subscribe now and return the event generator.

    Subscribing eagerly matters: this used to be a generator function, so the
    subscribe — and its TooManyStreamsError — only ran once the response had
    started streaming, and the caller's 429 handler could never fire.
    """
    ensure_redis_listener()
    queue = hub.subscribe(user_id)
    return _drain(user_id, queue)


def _drain(user_id: int, queue: Queue[dict[str, Any] | None]):
    deadline = monotonic() + MAX_STREAM_SECONDS
    try:
        while True:
            remaining = deadline - monotonic()
            if remaining <= 0:
                # EventSource reconnects on a clean close, so this is
                # transparent to the client.
                return
            try:
                event = queue.get(timeout=min(_EVENT_QUEUE_TIMEOUT_SECONDS, remaining))
            except Empty:
                yield {
                    "type": "heartbeat",
                    "payload": {},
                }
                continue

            if event is None:
                return
            yield event
    finally:
        hub.unsubscribe(user_id, queue)


def reset_live_notification_hub() -> None:
    global hub
    hub = LiveNotificationHub()
