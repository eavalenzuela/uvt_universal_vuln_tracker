"""Runtime file storage locations.

Every file the app writes at runtime lives under one root so a deployment only
has to mount (and back up) a single volume:

    DATA_DIR/report_artifacts   generated CSV/JSON/PDF exports
    DATA_DIR/branding           uploaded PDF logos
    DATA_DIR/finding_attachments  finding evidence files
    DATA_DIR/vuln_attachments   vulnerability evidence files

DATA_DIR defaults to Flask's instance folder. Each subdirectory can also be
overridden on its own (REPORT_ARTIFACT_DIR, BRANDING_DIR, ATTACHMENT_DIR, FINDING_ATTACHMENT_DIR).

In Docker the backend and the Celery worker must share this volume: async PDF
reports are rendered by the worker and downloaded through the backend.
"""

from __future__ import annotations

import os
from pathlib import Path

from flask import current_app


def data_root() -> str:
    return current_app.config.get("DATA_DIR") or current_app.instance_path


def storage_dir(override_key: str, subdir: str) -> Path:
    """Return (creating if needed) the directory for one kind of runtime file."""
    root = current_app.config.get(override_key) or os.path.join(data_root(), subdir)
    path = Path(root)
    path.mkdir(parents=True, exist_ok=True)
    return path
