"""Celery task definitions for background operations.

Each task runs inside a Flask application context (see celery_app.py).
Tasks are imported automatically when the Celery worker starts.
"""

from __future__ import annotations

import logging
from collections.abc import Sized
from datetime import UTC, datetime
from typing import Any

from .celery_app import celery
from .database import db

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Plugin execution
# ---------------------------------------------------------------------------


@celery.task(bind=True, name="uvt.run_plugin", max_retries=0)
def run_plugin_task(self, *, run_id: int, plugin_id: str, config: dict[str, Any] | None = None):
    """Execute a single plugin run in the background."""
    from .plugins.runner import get_plugin_run_by_id
    from .plugins.state import save_plugin_run_result

    run = get_plugin_run_by_id(run_id)
    if not run:
        logger.error("Plugin run %s not found", run_id)
        return {"status": "error", "detail": "Plugin run not found"}

    # Store Celery task ID on the run record for status lookups
    if not run.celery_task_id:
        run.celery_task_id = self.request.id
        db.session.commit()

    from flask import current_app

    registry = current_app.extensions.get("plugin_registry")
    if not registry:
        logger.error("Plugin registry not available")
        save_plugin_run_result(
            run, status="failed", finished_at=datetime.now(UTC), error="Plugin registry not available"
        )
        return {"status": "failed", "detail": "Plugin registry not available"}

    try:
        plugin = registry.create(plugin_id, config=config)
        result = plugin.run()

        stats: dict[str, Any] | None = None
        if isinstance(result, dict):
            stats_payload = result.get("stats")
            if isinstance(stats_payload, dict):
                stats = stats_payload
        if stats is None and isinstance(result, Sized) and not isinstance(result, (str, bytes)):
            stats = {"items_processed": len(result)}

        artifacts = []
        if isinstance(result, dict) and isinstance(result.get("artifacts"), list):
            artifacts = result.get("artifacts")
        elif getattr(plugin, "artifact_descriptors", None):
            artifacts = [vars(item) for item in plugin.artifact_descriptors]

        save_plugin_run_result(
            run,
            status="success",
            finished_at=datetime.now(UTC),
            stats=stats,
            artifact_descriptors=artifacts,
        )
        return {"status": "success", "run_id": run.id}

    except Exception as exc:
        logger.exception("Plugin run failed for %s", plugin_id)
        save_plugin_run_result(
            run,
            status="failed",
            finished_at=datetime.now(UTC),
            error=str(exc),
        )
        return {"status": "failed", "run_id": run.id, "error": str(exc)}


# ---------------------------------------------------------------------------
# Notification scan
# ---------------------------------------------------------------------------


@celery.task(bind=True, name="uvt.run_due_plugins", max_retries=0)
def run_due_plugins_task(self):
    """Run every enabled plugin whose schedule says it is due.

    Beat calls this hourly; each plugin's own ``interval_minutes`` /
    ``schedule_cron`` decides whether it actually runs. Without it, a plugin's
    schedule was configurable in the UI but nothing ever consulted it — the
    only way to run a plugin was to press the button.
    """
    from flask import current_app

    from .plugins.runner import run_plugins

    registry = current_app.extensions.get("plugin_registry")
    if registry is None:
        logger.error("Plugin registry unavailable; skipping scheduled plugin run")
        return {"status": "error", "detail": "Plugin registry unavailable"}

    runs = run_plugins(registry, only_due=True)
    db.session.commit()
    return {
        "status": "success",
        "runs": len(runs),
        "plugin_ids": [r.plugin_id for r in runs],
    }


@celery.task(bind=True, name="uvt.notification_scan", max_retries=0)
def notification_scan_task(self, *, dry_run: bool = False):
    """Run the scheduled notification scan in the background."""
    from .services.notification_rules import run_scheduled_notification_scan

    logs = run_scheduled_notification_scan(dry_run=dry_run)
    db.session.commit()
    return {"status": "success", "delivery_attempts": len(logs)}


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------


@celery.task(bind=True, name="uvt.generate_report", max_retries=0)
def generate_report_task(self, *, artifact_id: int):
    """Finalize a pending ReportArtifact: a PDF, or (v4.14.0) a findings or
    vulnerabilities CSV/JSON export.

    The route handler creates the artifact row in `pending` state and
    dispatches this task with its id. The worker reads filters and
    `_pdf_layout` off the row, renders the PDF, persists the file, and
    flips status to `ready` (or `failed` with an `error` message).
    """
    from .api.report_exports import _finalize_artifact

    try:
        artifact = _finalize_artifact(artifact_id)
        if artifact is None:
            return {"status": "failed", "error": "artifact not found"}
        return {"status": "success", "artifact_id": artifact.id}
    except Exception as exc:
        logger.exception("PDF artifact finalize failed for %s", artifact_id)
        return {"status": "failed", "artifact_id": artifact_id, "error": str(exc)}


@celery.task(bind=True, name="uvt.expire_risk_acceptances", max_retries=0)
def expire_risk_acceptances_task(self):
    """Return lapsed risk acceptances to the queue and notify their owners."""
    from .services.risk_acceptance import expire_risk_acceptances

    return expire_risk_acceptances()


@celery.task(bind=True, name="uvt.run_due_report_schedules", max_retries=0)
def run_due_report_schedules_task(self):
    """Deliver daily/weekly report schedules that are due (or due a retry)."""
    from .api.report_schedules import run_due_report_schedules

    result = run_due_report_schedules()
    logger.info("Report schedules: %s", result)
    return result


@celery.task(bind=True, name="uvt.sync_deployment_findings", max_retries=0)
def sync_deployment_findings_task(self):
    """Safety net for the deployment findings kept in step on every change."""
    from .services.deployment_findings import sync_all_deployment_findings

    result = sync_all_deployment_findings().as_dict()
    db.session.commit()
    logger.info("Deployment findings sync: %s", result)
    return result


# ---------------------------------------------------------------------------
# Data retention
# ---------------------------------------------------------------------------


@celery.task(bind=True, name="uvt.purge_old_data", max_retries=0)
def purge_old_data_task(self):
    """Purge old records based on configured retention policies."""
    from .services.data_retention import purge_old_records

    results = purge_old_records(dry_run=False)
    total = sum(results.values())
    logger.info("Data retention purge complete: %d total rows deleted (%s)", total, results)
    return {"status": "success", "purged": results, "total": total}


# ---------------------------------------------------------------------------
# Pipeline heartbeat
# ---------------------------------------------------------------------------

WORKER_HEARTBEAT_KEY = "uvt:worker_heartbeat"
# Three missed beats (scheduled every 60s) before the key expires.
WORKER_HEARTBEAT_TTL_SECONDS = 180


@celery.task(bind=True, name="uvt.worker_heartbeat", max_retries=0, ignore_result=True)
def worker_heartbeat_task(self):
    """Record that a worker just executed a beat-scheduled task."""
    import redis as redis_lib
    from flask import current_app

    client = redis_lib.from_url(current_app.config.get("REDIS_URL") or "redis://localhost:6379/0", socket_timeout=2)
    client.set(WORKER_HEARTBEAT_KEY, datetime.now(UTC).isoformat(), ex=WORKER_HEARTBEAT_TTL_SECONDS)


@celery.task(name="uvt.snapshot_risk")
def snapshot_risk_task():
    from .services.risk_history import capture_risk_snapshot

    created = capture_risk_snapshot()
    db.session.commit()
    return {"created": created}
