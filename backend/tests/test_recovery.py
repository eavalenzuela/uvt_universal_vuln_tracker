import io
import os
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy.engine import make_url

from backend.recovery import STORES, backup, restore
from backend.uvt_app import create_app


def test_restore_evidence_offline(tmp_path, monkeypatch, client, app, admin_user, auth_header, sample_findings):
    if os.getenv("UVT_TEST_DATABASE_URL"):
        pytest.skip("Offline restore rehearsal uses a dedicated SQLite database")
    from backend.database import db

    headers = auth_header(admin_user)
    upload = client.post(
        f"/api/findings/{sample_findings[0]}/attachments",
        data={"file": (io.BytesIO(b"deployment evidence"), "notes.txt")},
        headers=headers,
    )
    assert upload.status_code == 201
    link = upload.get_json()["download_url"]
    root = Path(app.config["DATA_DIR"])
    for key in STORES.values():
        monkeypatch.delenv(key, raising=False)
    for name in ("branding", "report_artifacts"):
        (root / name).mkdir(exist_ok=True)
        (root / name / "sample").write_text("kept")
    # Make a file-backed copy of the populated test database for the CLI.
    import sqlite3
    from contextlib import closing

    with db.engine.connect() as c, closing(sqlite3.connect(tmp_path / "original.db")) as dest:
        c.connection.driver_connection.backup(dest)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path}/original.db")
    monkeypatch.setenv("DATA_DIR", str(root))
    command = [sys.executable, "-m", "backend.recovery", "upgrade", "--backup-dir", str(tmp_path / "bundles")]
    subprocess.run([*command, "--dry-run"], check=True)
    assert not (tmp_path / "bundles").exists()
    subprocess.run(command, check=True)
    (bundle,) = (tmp_path / "bundles").iterdir()
    root.rename(tmp_path / "offline")
    restored = tmp_path / "restored"
    restore(bundle, restored)
    for name in ("branding", "report_artifacts"):
        assert (restored / name / "sample").read_text() == "kept"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{restored}/uvt.db")
    monkeypatch.setenv("DATA_DIR", str(restored))
    target = create_app()
    with target.app_context():
        with target.test_client().get(link, headers=headers) as result:
            assert result.status_code == 200
            assert result.data == b"deployment evidence"
        db.session.remove()
        db.engine.dispose()
    with pytest.raises(ValueError, match="new directory"):
        restore(bundle, restored)
    (bundle / "files" / "branding" / "sample").write_text("changed")
    with pytest.raises(ValueError, match="corrupt"):
        restore(bundle, tmp_path / "second")


def test_failed_backup_stops_upgrade(tmp_path, monkeypatch):
    monkeypatch.setenv("REPORT_ARTIFACT_DIR", str(tmp_path / "data"))
    with pytest.raises(ValueError, match="outside"):
        backup(make_url("sqlite:///unavailable.db"), tmp_path, tmp_path / "data" / "backups")
