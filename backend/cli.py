import click
from flask import current_app
from flask.cli import with_appcontext

from .database import db
from .models import User
from .auth import PasswordTooWeakError, hash_password, validate_password
from .plugins.runner import run_plugins
from .services.notification_rules import run_scheduled_notification_scan
from .services.data_retention import purge_old_records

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

    user = User.query.filter(
        (User.username == username) | (User.email == email)
    ).first()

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
    click.echo("Deployment findings: {findings_created} created, {findings_reopened} reopened, "
               "{findings_resolved} resolved.".format(**result.as_dict()))
