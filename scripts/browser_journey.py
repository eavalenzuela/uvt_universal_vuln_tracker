"""Run the two-server quick start with a temporary database and real Chromium."""

import csv
import json
import os
import re
import secrets
import threading
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

from .serve_frontend import frontend_server


def journey(page, url, code):
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.set_default_timeout(15000)
    page.goto(url)
    page.locator("#setup-code").fill(code)
    page.locator("#setup-email").fill("qa@example.com")
    password = secrets.token_urlsafe(28) + "Aa1!"
    for name in ("password", "confirm"):
        page.locator(f"#setup-{name}").fill(password)
    page.get_by_role("button", name="Create Admin", exact=True).click()
    expect(page.get_by_text("Risk Overview Summary", exact=True).first).to_be_visible(timeout=15000)
    page.get_by_role("link", name="Findings", exact=True).first.click()

    def upload(rows, full=False):
        page.get_by_role("button", name="Import scan results", exact=True).click()
        dialog = page.get_by_role("dialog")
        if full:
            dialog.locator("[name=resolve_missing]").select_option("1")
        doc = {"ArtifactName": "sample:qa", "Results": [{"Target": "sample", "Vulnerabilities": rows}]}
        dialog.locator("input[type=file]").set_input_files(
            {"name": "sample.json", "mimeType": "application/json", "buffer": json.dumps(doc).encode()}
        )
        dialog.get_by_role("button", name="Import", exact=True).click()

    cve = "CVE-2099-0555"
    upload([{"VulnerabilityID": cve, "PkgName": pkg, "Severity": "CRITICAL"} for pkg in ("alpha", "beta")])
    link = page.get_by_role("link", name=cve, exact=True)
    link.click()
    expect(page.get_by_text("Active evidence (2)", exact=True)).to_be_visible()
    with page.expect_response(lambda r: r.request.method == "PATCH" and "/api/findings/" in r.url) as changed:
        page.get_by_label("Status", exact=True).select_option("In Progress")
    assert changed.value.ok
    expect(page.get_by_text("Status: In Progress", exact=True).first).to_be_visible()
    page.goto(url + "#/findings")
    page.get_by_role("checkbox", name="Select finding", exact=False).first.check()
    page.get_by_role("button", name="New campaign").click()
    dialog = page.get_by_role("dialog")
    dialog.locator("[name=name]").fill("QA rollout")
    dialog.locator("[name=owner_id]").select_option(label="admin")
    dialog.locator("[name=deadline]").fill("2099-12-01")
    dialog.get_by_role("button", name="Save", exact=True).click()
    expect(page.get_by_text("0 of 1 complete", exact=True)).to_be_visible()
    page.get_by_role("button", name="QA rollout").click()
    expect(page).to_have_url(re.compile("campaign_id="))
    with page.expect_download() as download:
        page.get_by_role("button", name="Export CSV", exact=True).click()
    with download.value.path().open(encoding="utf-8-sig", newline="") as exported:
        rows = list(csv.DictReader(exported))
    assert [(r["cve_id"], r["status"]) for r in rows] == [(cve, "In Progress")]
    page.get_by_role("button", name="Reset", exact=True).click()
    for apply in (False, True):
        upload([], full=True)
        confirm = page.get_by_role("alertdialog")
        expect(confirm).to_contain_text("resolve 1 finding")
        confirm.get_by_role("button", name="Apply rescan" if apply else "Cancel").click()
        expect(dialog).to_have_count(0)
        if not apply:
            expect(link).to_be_visible()
    expect(link).to_have_count(0)
    expect(page.get_by_text("1 of 1 complete", exact=True)).to_be_visible()
    page.goto(url + "#/systems")
    page.get_by_role("button", name="Import history").click()
    expect(dialog.get_by_text("trivy · sample.json", exact=True)).to_have_count(2)
    dialog.get_by_role("button", name="Close").click()
    page.get_by_label("Data quality", exact=True).select_option("unowned")
    page.get_by_role("link", name=re.compile(r"sample:qa · #")).click()
    for action in ("Retire", "Reactivate"):
        page.get_by_role("button", name=action, exact=True).click()
        page.get_by_role("alertdialog").get_by_role("button", name=action, exact=True).click()
        expect(page.get_by_role("alertdialog")).to_have_count(0)
    expect(page.get_by_role("button", name="Retire", exact=True)).to_be_visible()
    assert not errors, errors


def main():
    with TemporaryDirectory() as state, frontend_server(port=0) as ui:
        url = f"http://127.0.0.1:{ui.server_port}/"
        os.environ.update(
            FLASK_ENV="development",
            DATABASE_URL=f"sqlite:///{Path(state) / 'browser.db'}",
            DATA_DIR=state,
            REPORT_ARTIFACT_DIR="",
            FINDING_ATTACHMENT_DIR="",
            ATTACHMENT_DIR="",
            BRANDING_DIR="",
            RATE_LIMIT_BACKEND="memory",
            SECRET_KEY=secrets.token_urlsafe(40),
            JWT_SECRET=secrets.token_urlsafe(40),
            FLASK_SKIP_DOTENV="1",
            CELERY_ENABLED="false",
            DB_AUTO_UPGRADE_FRESH="true",
            CACHE_ENABLED="false",
            AUTH_COOKIE_SECURE="false",
            CORS_ALLOWED_ORIGINS=url.rstrip("/"),
        )
        from backend.database import db
        from backend.services.first_run_setup import setup_code
        from backend.uvt_app import create_app

        app = create_app()
        with make_server("127.0.0.1", 0, app, threaded=True) as api:
            ui.api_url = f"http://127.0.0.1:{api.server_port}"
            for server in (api, ui):
                threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                with sync_playwright() as pw:
                    browser = pw.chromium.launch()
                    journey(browser.new_page(), url, setup_code(app.config["SECRET_KEY"]))
                    browser.close()
            finally:
                ui.shutdown()
                api.shutdown()
                with app.app_context():
                    db.engine.dispose()
    print("PASS setup, import, triage, campaign, CSV, clean rescan and history")


if __name__ == "__main__":
    main()
