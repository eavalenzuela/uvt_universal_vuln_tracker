import click
from flask import current_app
from flask.cli import with_appcontext

from .auth import PasswordTooWeakError, hash_password, validate_password
from .database import db
from .models import User
from .plugins.runner import run_plugins
from .services.data_retention import purge_old_records
from .services.notification_rules import run_scheduled_notification_scan


def _celery_enabled():
    return current_app.config.get("CELERY_ENABLED", False)


@click.command("seed-admin")
@click.option("--username", required=True, help="Admin username")
@click.option("--email", required=True, help="Admin email")
@click.option("--password", required=True, help="Admin password")
@with_appcontext
def seed_admin(username, email, password):
    """
    Create or update an Admin user.
    Safe to run multiple times.
    """
    # The bootstrap Admin is the account with the most authority and the
    # longest life, so it gets the same policy as every other account. This
    # used to call hash_password() directly, which let the documented
    # '--password changeme' through.
    try:
        validate_password(password, username=username, email=email)
    except PasswordTooWeakError as exc:
        raise click.ClickException(f"{exc}. Choose a stronger password for the Admin account.") from exc

    user = User.query.filter((User.username == username) | (User.email == email)).first()

    if user:
        user.username = username
        user.email = email
        user.password_hash = hash_password(password)
        user.role = "Admin"
        user.is_active = True
        action = "updated"
    else:
        user = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            role="Admin",
            is_active=True,
        )
        db.session.add(user)
        action = "created"

    db.session.flush()
    # Nobody joins a team automatically (v4.7.0); the bootstrap Admin starts
    # in the Default team so the records they create have a home.
    from .models import UserTeam
    from .services.team_scope import add_membership, ensure_default_team

    if UserTeam.query.filter_by(user_id=user.id).first() is None:
        add_membership(user.id, ensure_default_team().id)
    db.session.commit()

    click.echo(f"Admin user {action}: {username}")


@click.command("setup-code")
@with_appcontext
def setup_code_cli():
    """Show the code for the browser's first-run setup (create the first Admin)."""
    from flask import current_app

    from .services.first_run_setup import setup_code, setup_needed

    if not setup_needed():
        click.echo("Setup is complete: an active Admin exists. Sign in, or use `flask seed-admin`.")
        return
    click.echo(f"Setup code: {setup_code(current_app.config['SECRET_KEY'])}")
    click.echo("Open UVT in a browser and enter it to create the first Admin.")


@click.command("run-plugins")
@click.option("--plugin-id", help="Run a specific plugin by id.")
@click.option(
    "--include-disabled",
    is_flag=True,
    help="Include disabled plugins when running all plugins.",
)
@click.option(
    "--only-due",
    is_flag=True,
    help="Skip plugins that are not due based on interval_minutes.",
)
@with_appcontext
def run_plugins_cli(plugin_id, include_disabled, only_due):
    """
    Run enabled plugins or a specific plugin.
    Designed to be cron-friendly (runs once and exits).
    """
    registry = current_app.extensions.get("plugin_registry")
    if not registry:
        raise click.ClickException("Plugin registry is not initialized.")
    if plugin_id:
        known_ids = {plugin.plugin_id for plugin in registry.list_plugins()}
        if plugin_id not in known_ids:
            raise click.ClickException(f"No plugin registered with id '{plugin_id}'.")
    runs = run_plugins(
        registry,
        plugin_id=plugin_id,
        include_disabled=include_disabled,
        only_due=only_due,
    )
    click.echo(f"Completed {len(runs)} plugin run(s).")


@click.command("run-notification-scan")
@click.option("--dry-run", is_flag=True, help="Evaluate scheduled notification rules without external delivery.")
@with_appcontext
def run_notification_scan_cli(dry_run):
    """
    Run scheduled vulnerability notification scan once and exit.
    """
    logs = run_scheduled_notification_scan(dry_run=dry_run)
    db.session.commit()
    click.echo(f"Completed scheduled notification scan with {len(logs)} delivery attempt(s).")


@click.command("purge-old-data")
@click.option("--dry-run", is_flag=True, help="Show what would be deleted without actually deleting.")
@with_appcontext
def purge_old_data_cli(dry_run):
    """
    Purge old records based on retention policy configuration.
    Deletes audit logs, notification delivery logs, plugin runs,
    and report artifacts older than their configured retention periods.
    """
    results = purge_old_records(dry_run=dry_run)
    prefix = "[DRY RUN] Would delete" if dry_run else "Deleted"
    for table, count in results.items():
        click.echo(f"  {prefix} {count} row(s) from {table}")
    total = sum(results.values())
    click.echo(f"\n{prefix} {total} total row(s).")


@click.command("sync-deployment-findings")
@with_appcontext
def sync_deployment_findings_cli():
    """
    Create, reopen or resolve the findings implied by what each system runs
    (its deployments and the vulnerabilities linked to those app versions).
    Run once after upgrading to v4.9.0; also runs nightly.
    """
    from .services.deployment_findings import sync_all_deployment_findings

    result = sync_all_deployment_findings()
    db.session.commit()
    click.echo(
        "Deployment findings: {findings_created} created, {findings_reopened} reopened, "
        "{findings_resolved} resolved.".format(**result.as_dict())
    )


@click.command("seed-demo")
@click.option("--reset", is_flag=True, help="Remove the demo data first, then load it again.")
@click.option("--remove", is_flag=True, help="Remove the demo data and stop.")
@click.option("--seed", default=1, show_default=True, help="Random seed: the same seed gives the same demo.")
@click.option("--yes", is_flag=True, help="Do not ask for confirmation.")
@with_appcontext
def seed_demo_cli(reset, remove, seed, yes):
    """
    Load demo data: two teams ("Demo: Payments", "Demo: Platform") with apps,
    systems, real CVEs and six months of findings. Everything stays in those
    teams; --remove takes it away again. The demo people cannot sign in.
    """
    from .services.demo_data import DemoDataError, demo_exists, remove_demo, seed_demo

    if reset and remove:
        raise click.UsageError("Use --reset or --remove, not both.")
    try:
        exists = demo_exists()
        if remove:
            if not yes:
                click.confirm("Remove the demo teams and everything in them?", abort=True)
            counts = remove_demo()
            db.session.commit()
            click.echo("Removed: " + ", ".join(f"{v} {k}" for k, v in counts.items()))
            return
        if exists and not reset:
            raise DemoDataError("Demo data is already loaded. Use --reset to replace it or --remove to delete it.")
        if not yes:
            click.confirm(
                "Add demo teams with sample apps, systems and findings to this database? "
                "Admins will see them alongside real data until you remove them",
                abort=True,
            )
        if exists:
            remove_demo()
        summary = seed_demo(seed=seed)
        db.session.commit()
    except DemoDataError as exc:
        db.session.rollback()
        raise click.ClickException(str(exc)) from exc
    statuses = ", ".join(f"{n} {s}" for s, n in sorted(summary.by_status.items()))
    click.echo(
        f"Demo loaded: {summary.teams} teams, {summary.people} people (sign-in disabled), {summary.apps} apps, "
        f"{summary.systems} systems, {summary.findings} findings ({statuses}); "
        f"{summary.vulnerabilities_added} CVEs added, {summary.vulnerabilities_reused} already in the catalog."
    )
    click.echo("Admins see the demo teams. To look around as a team member, add yourself in Admin > Teams.")


@click.command("snapshot-risk")
@with_appcontext
def snapshot_risk_cli():
    """Capture today's product risk once, for installations without Celery Beat."""
    from .services.risk_history import capture_risk_snapshot

    created = capture_risk_snapshot()
    db.session.commit()
    click.echo("Risk snapshot recorded." if created else "Today's risk snapshot already exists.")
