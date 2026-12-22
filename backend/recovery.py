"""Offline backup, upgrade and restore to a new location. Stop writers first."""

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from flask import Flask
from flask_migrate import upgrade
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

from .database import MIGRATIONS_DIR, init_database

STORES = {
    "report_artifacts": "REPORT_ARTIFACT_DIR",
    "branding": "BRANDING_DIR",
    "vuln_attachments": "ATTACHMENT_DIR",
    "finding_attachments": "FINDING_ATTACHMENT_DIR",
}
REFERENCES = {
    "report_artifacts": ("report_artifacts", "storage_path"),
    "branding": ("organization_branding", "logo_path"),
    "finding_attachments": ("finding_attachments", "storage_path"),
}


def inventory(root):
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Unexpected symbolic link {path}")
        if path.is_file() and path != root / "manifest.json":
            with path.open("rb") as handle:
                result[path.relative_to(root).as_posix()] = hashlib.file_digest(handle, "sha256").hexdigest()
    return result


def pg(command, url, *args):
    # Keep the password out of command lines and subprocess error messages.
    env = os.environ.copy()
    if url.password is not None:
        env["PGPASSWORD"] = url.password
    database = url.set(drivername="postgresql")._replace(password=None).render_as_string()
    subprocess.run([command, "--no-password", "--dbname", database, *args], env=env, check=True)


def sqlite_copy(source, destination):
    with (
        closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as src,
        closing(sqlite3.connect(destination)) as dst,
    ):
        src.backup(dst)
        if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("SQLite integrity check failed")


def backup(url, root, output):
    stores = {name: Path(os.getenv(key) or root / name).resolve() for name, key in STORES.items()}
    if any(output.resolve().is_relative_to(path) for path in stores.values()):
        raise ValueError("Place backups outside runtime storage")
    bundle = output / datetime.now(UTC).strftime("uvt-%Y%m%dT%H%M%S%fZ")
    bundle.mkdir(mode=0o700, parents=True)
    if url.get_backend_name() == "sqlite":
        path = Path(url.database)
        if path.exists():
            sqlite_copy(path, bundle / "database.sqlite")
        else:
            raise ValueError("No SQLite database found. For a new installation run flask db upgrade.")
    else:
        pg("pg_dump", url, "--format=custom", "--file", bundle / "database.dump")
    for name, source in stores.items():
        if source.exists():
            shutil.copytree(source, bundle / "files" / name, symlinks=True)
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            for store, (table, column) in REFERENCES.items():
                if not inspect(conn).has_table(table):
                    continue
                for key, value in conn.execute(text(f"SELECT id, {column} FROM {table} WHERE {column} IS NOT NULL")):
                    path = Path(value)
                    if path.resolve().parent != stores[store] or not (bundle / "files" / store / path.name).is_file():
                        raise ValueError(f"Check storage configuration or missing file for {table} row {key}")
    finally:
        engine.dispose()
    manifest = {"format": 1, "engine": url.get_backend_name(), "files": inventory(bundle)}
    (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print(f"Backup retained at {bundle}", flush=True)
    return bundle


def restore(bundle, destination, postgres_url=None):
    manifest = json.loads((bundle / "manifest.json").read_text())
    if manifest.get("format") != 1 or manifest["files"] != inventory(bundle):
        raise ValueError("Incomplete or corrupt backup")
    destination = destination.resolve()
    if destination.exists() or destination.is_relative_to(bundle.resolve()):
        raise ValueError("Restore requires a new directory outside the backup")
    postgres = manifest["engine"] == "postgresql"
    if postgres != bool(postgres_url):
        raise ValueError("Use --restore-postgres-url only for a PostgreSQL archive")
    if postgres:
        url = make_url(postgres_url)
        if url.get_backend_name() != "postgresql" or not url.database:
            raise ValueError("Choose an empty PostgreSQL database")
        engine = create_engine(url)
        if inspect(engine).get_table_names():
            raise ValueError("PostgreSQL restore target must be empty")
    destination.mkdir(mode=0o700, parents=True)
    if (bundle / "files").is_dir():
        shutil.copytree(bundle / "files", destination, dirs_exist_ok=True)
    if postgres:
        pg("pg_restore", url, "--single-transaction", "--no-owner", "--no-acl", bundle / "database.dump")
    else:
        db_path = destination / "uvt.db"
        sqlite_copy(bundle / "database.sqlite", db_path)
        engine = create_engine(f"sqlite:///{db_path}")
    # Stored paths can be absolute. A rehearsal must never read or delete
    # files on the original volume. UVT generates flat, unique filenames.
    with engine.begin() as conn:
        for store, (table, column) in REFERENCES.items():
            if not inspect(conn).has_table(table):
                continue
            rows = conn.execute(text(f"SELECT id, {column} FROM {table} WHERE {column} IS NOT NULL")).all()
            for key, old in rows:
                target = destination / store / Path(old.replace(chr(92), "/")).name
                if not target.is_file():
                    raise ValueError(f"Missing file for {table} row {key}")
                conn.execute(
                    text(f"UPDATE {table} SET {column}=:path WHERE id=:key"), {"key": key, "path": str(target)}
                )
    engine.dispose()
    print(f"Restored to {destination}. Use it as DATA_DIR with directory overrides unset.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["backup", "upgrade", "restore"])
    parser.add_argument("--database-url")
    parser.add_argument("--backup-dir", type=Path, default=Path("backups"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--destination", type=Path)
    parser.add_argument("--restore-postgres-url")
    args = parser.parse_args()
    if args.action == "restore":
        if not args.bundle or not args.destination or args.dry_run or args.database_url:
            parser.error(
                "Restore needs --bundle and --destination, and a separate --restore-postgres-url for PostgreSQL"
            )
        restore(args.bundle, args.destination, args.restore_postgres_url)
        return
    defaults = {}
    for source in (Path("backend/dev.env"), Path(".env")):
        if source.is_file():
            for line in source.read_text().splitlines():
                key, sep, value = line.partition("=")
                if sep and key.strip().isidentifier():
                    defaults[key.strip()] = value.strip().strip("\"'")
    for key in ("DATABASE_URL", "DATA_DIR", *STORES.values()):
        if key in defaults:
            os.environ.setdefault(key, defaults[key])
    raw = args.database_url or os.getenv("DATABASE_URL")
    if not raw:
        parser.error("Set DATABASE_URL explicitly")
    url = make_url(raw)
    # A minimal Flask app avoids first-run writes and automatic migrations.
    app = Flask("backend.uvt_app")
    if url.get_backend_name() == "sqlite":
        if not url.database or url.database == ":memory:" or url.query.get("uri"):
            parser.error("Choose a file-backed SQLite database")
        path = (Path(app.instance_path) / url.database).resolve()
        if not path.is_file():
            parser.error(f"No database at {path}. Initialize a fresh installation with flask db upgrade.")
        url = url.set(database=str(path))
    elif url.get_backend_name() != "postgresql":
        parser.error("Unsupported database")
    if args.dry_run:
        with create_engine(url).connect() as conn:
            print("Current", MigrationContext.configure(conn).get_current_heads())
        print("Target", ScriptDirectory(MIGRATIONS_DIR).get_heads())
        return
    backup(url, Path(os.getenv("DATA_DIR") or app.instance_path), args.backup_dir)
    if args.action == "upgrade":
        app.config["SQLALCHEMY_DATABASE_URI"] = url
        init_database(app)
        with app.app_context():
            upgrade()


if __name__ == "__main__":
    main()
