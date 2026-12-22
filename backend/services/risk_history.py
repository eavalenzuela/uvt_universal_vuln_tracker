"""Daily product exposure, measured at collection time and never reconstructed from edits."""

from datetime import UTC, datetime

from sqlalchemy import and_, case, func, or_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ..database import db
from ..models import (
    Finding,
    Product,
    ProductRisk,
    ProductVersion,
    RiskSnapshot,
    System,
    SystemDeployment,
    Vulnerability,
)
from ..models.findings import OPEN_FINDING_STATUSES
from .findings import effective_severity_expr
from .team_scope import is_admin, team_ids_for_user

SEVERITY_WEIGHTS = {"Critical": 10, "High": 6, "Medium": 3, "Low": 1, "None": 0}
_METRICS = ("open_count", "open_critical_count", "overdue_sla_count", "weighted_risk_score")


def _measure(now):
    """One SQL statement for a consistent reading. Keep the two ownership
    dimensions separate until we know which teams the reader may see."""
    severity = effective_severity_expr()
    team = func.coalesce(Finding.team_id, System.team_id, Product.team_id)
    overdue = and_(
        Finding.sla_due_at < now,
        or_(
            Finding.risk_accepted.is_(False), Finding.risk_accepted_until.is_(None), Finding.risk_accepted_until <= now
        ),
    )
    return (
        db.session.query(
            Product.id.label("product_id"),
            Product.name.label("product_name"),
            Product.team_id.label("product_team_id"),
            ProductVersion.id.label("product_version_id"),
            ProductVersion.version.label("product_version"),
            team.label("team_id"),
            func.count(Finding.id).label("open_count"),
            func.sum(case((severity == "Critical", 1), else_=0)).label("open_critical_count"),
            func.sum(case((overdue, 1), else_=0)).label("overdue_sla_count"),
            func.sum(case(SEVERITY_WEIGHTS, value=severity, else_=0)).label("weighted_risk_score"),
        )
        .select_from(Product)
        .join(ProductVersion, ProductVersion.product_id == Product.id)
        .outerjoin(SystemDeployment, SystemDeployment.product_version_id == ProductVersion.id)
        .outerjoin(System, System.id == SystemDeployment.system_id)
        .outerjoin(Finding, and_(Finding.system_id == System.id, Finding.status.in_(OPEN_FINDING_STATUSES)))
        .outerjoin(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .group_by(Product.id, Product.name, Product.team_id, ProductVersion.id, ProductVersion.version, team)
    )


def capture_risk_snapshot(*, now=None):
    """Claim the day before collecting. A retry or concurrent worker cannot
    replace a measurement. The caller commits both the header and its rows."""
    now = (now or datetime.now(UTC)).astimezone(UTC)
    day = now.date()
    insert = sqlite_insert if db.engine.dialect.name == "sqlite" else pg_insert
    claim = insert(RiskSnapshot).values(day=day, captured_at=now).on_conflict_do_nothing(index_elements=["day"])
    if not db.session.execute(claim).rowcount:
        return False
    rows = [dict(row._mapping, day=day) for row in _measure(now)]
    if rows:
        db.session.execute(ProductRisk.__table__.insert(), rows)
    return True


def _bucket(when, unit):
    if unit == "day":
        return when.strftime("%Y-%m-%d")
    if unit == "week":
        year, week, _ = when.isocalendar()
        return f"{year}-W{week:02d}"
    return when.strftime("%Y-%m")


def product_risk_series(*, start, end, now, bucket, product_ids, version_ids, user):
    """Use one observation per bucket across the whole portfolio. Missing
    collections remain gaps. A query ending in the past never sees live data."""
    times = {}
    for snapshot in RiskSnapshot.query.filter(
        RiskSnapshot.captured_at >= start, RiskSnapshot.captured_at <= end
    ).order_by(RiskSnapshot.day):
        times[_bucket(snapshot.captured_at, bucket)] = snapshot.captured_at

    live = start <= now <= end
    if live:
        times[_bucket(now, bucket)] = now
    allowed = None if is_admin(user) else team_ids_for_user(user)
    grouped = {}

    def add_rows(query, columns, *, current):
        if allowed is not None:
            query = query.filter(columns.team_id.in_(allowed), columns.product_team_id.in_(allowed))
        if product_ids:
            query = query.filter(columns.product_id.in_(product_ids))
        if version_ids:
            query = query.filter(columns.product_version_id.in_(version_ids))
        for row in query:
            period = _bucket(now if current else row.day, bucket)
            entry = grouped.setdefault(
                (period, row.product_version_id),
                {
                    "product_id": row.product_id,
                    "product_name": row.product_name,
                    "product_version_id": row.product_version_id,
                    "product_version": row.product_version,
                    "bucket": period,
                    "as_of": times[period].isoformat(),
                    "live": current,
                    **dict.fromkeys(_METRICS, 0),
                },
            )
            for metric in _METRICS:
                entry[metric] += getattr(row, metric)

    days = [ts.date() for ts in times.values() if ts != now or not live]
    if days:
        add_rows(ProductRisk.query.filter(ProductRisk.day.in_(days)), ProductRisk, current=False)
    if live:
        current = _measure(now).subquery()
        add_rows(db.session.query(current), current.c, current=True)

    items = sorted(grouped.values(), key=lambda r: (r["product_name"], r["product_version"], r["bucket"]))
    latest = max(times, default=None)
    top = sorted(
        (r for r in items if r["bucket"] == latest and r["open_count"]),
        key=lambda r: (r["weighted_risk_score"], r["open_critical_count"], r["overdue_sla_count"]),
        reverse=True,
    )[:5]
    return {
        "bucket": bucket,
        "start_date": start.isoformat(),
        "end_date": end.isoformat(),
        "items": items,
        "top_risk_products": top,
        "measurements": [
            {"bucket": key, "as_of": ts.isoformat(), "live": live and ts == now} for key, ts in times.items()
        ],
    }
