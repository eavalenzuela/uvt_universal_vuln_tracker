"""The background pipeline must be observable: /api/health reports whether a
worker has executed a beat-scheduled task recently (informational only)."""

from datetime import datetime, timedelta, timezone

from backend.celery_app import BEAT_SCHEDULE
from backend.uvt_app import _worker_heartbeat_status


class FakeRedis:
    def __init__(self, value):
        self.value = value

    def get(self, key):
        return self.value


def _patch_redis(monkeypatch, value):
    import redis

    monkeypatch.setattr(redis, "from_url", lambda *a, **k: FakeRedis(value))


def test_heartbeat_is_scheduled():
    assert BEAT_SCHEDULE["worker-heartbeat"]["task"] == "uvt.worker_heartbeat"


def test_recent_heartbeat_reports_ok(monkeypatch):
    stamp = (datetime.now(timezone.utc) - timedelta(seconds=30)).isoformat().encode()
    _patch_redis(monkeypatch, stamp)
    status = _worker_heartbeat_status("redis://x")
    assert status["state"] == "ok"
    assert 25 <= status["last_heartbeat_seconds_ago"] <= 60


def test_missing_heartbeat_reports_stale(monkeypatch):
    _patch_redis(monkeypatch, None)
    assert _worker_heartbeat_status("redis://x") == {"state": "stale"}


def test_health_reports_worker_disabled_without_celery(client):
    body = client.get("/api/health").get_json()
    assert body["checks"]["worker"] == "disabled"
