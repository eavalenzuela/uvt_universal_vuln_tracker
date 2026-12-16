from __future__ import annotations

"""Dashboard and report numbers (v4: computed from findings).

Every function takes the user whose view it reports: numbers are scoped to
that user's teams exactly like GET /api/findings, and accept the same filter
parameters. Severity is the finding's effective severity (an override wins).
"""
import re
from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import selectinload

from ..api.validation import ValidationError
from ..database import db
from ..models import Finding, Product, ProductVersion, SystemDeployment, User, Vulnerability

SEVERITY_WEIGHTS = {"Critical": 10, "High": 6, "Medium": 3, "Low": 1, "None": 0}
OPEN_STATUSES = {"Open", "In Progress"}


def parse_csv_ints(value):
    if not value:
        return []
    parts = str(value).split(",")
    parsed = []
    for part in parts:
        item = part.strip()
        if not item:
            continue
        try:
            parsed.append(int(item))
        except ValueError as exc:
            raise ValueError("Filter values must be integer ids") from exc
    return parsed


def parse_iso_datetime(value, *, field):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except ValueError as exc:
        raise ValueError(f"{field} must be ISO-8601 datetime") from exc
    # Always return timezone-aware UTC so callers never mix naive/aware
    # datetimes (which raises TypeError on comparison, and silently differs
    # between SQLite and PostgreSQL).
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


_LAST_N_DAYS = re.compile(r"Last\s+(\d+)\s+days?\s*$", flags=re.IGNORECASE)

# Ranges the API understands. Anything else is a client bug, so it is rejected
# rather than silently treated as the 14-day default — which is how
# "range=All time" used to return a 14-day trend with no complaint.
NAMED_RANGES = ("Month to date", "Quarter to date", "Year to date")


def validate_range(range_value: str | None) -> str:
    """Return a canonical range expression, or raise ``ValueError``."""
    if not range_value:
        return "Last 14 days"
    value = str(range_value).strip()
    for named in NAMED_RANGES:
        if value.lower() == named.lower():
            return named
    match = _LAST_N_DAYS.match(value)
    if match:
        days = int(match.group(1))
        if 1 <= days <= 3650:
            return f"Last {days} days"
        raise ValueError("range must span between 1 and 3650 days")
    raise ValueError(
        f"Unsupported range {range_value!r}. Use 'Last N days', " + ", ".join(repr(n) for n in NAMED_RANGES)
    )


def range_start(range_value):
    now = datetime.now(timezone.utc)
    if range_value == "Month to date":
        return datetime(now.year, now.month, 1, tzinfo=timezone.utc)
    if range_value == "Quarter to date":
        quarter_start_month = (now.month - 1) // 3 * 3 + 1
        return datetime(now.year, quarter_start_month, 1, tzinfo=timezone.utc)
    if range_value == "Year to date":
        return datetime(now.year, 1, 1, tzinfo=timezone.utc)
    if range_value:
        match = _LAST_N_DAYS.match(str(range_value))
        if match:
            return now - timedelta(days=int(match.group(1)))
    return now - timedelta(days=14)


def _finding_query(filters, user, *, drop=("page", "page_size")):
    """Filtered, team-scoped findings. Filter errors surface as ValueError so
    every report endpoint answers them with a 400."""
    from .finding_reports import scoped_findings
    from .findings import build_finding_query

    params = {k: v for k, v in (dict(filters or {})).items() if k not in drop}
    try:
        q, _ = build_finding_query(params, base=scoped_findings(user))
    except ValidationError as exc:
        raise ValueError(exc.error) from exc
    return q.order_by(None)


def _aware(value):
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def _day_buckets(start, end):
    days = max(1, (end.date() - start.date()).days + 1)
    return [{"date": (start.date() + timedelta(days=i)).isoformat(), "count": 0} for i in range(days)]


def _bucket_add(buckets, start, when):
    when = _aware(when)
    if when is None:
        return
    idx = (when.date() - start.date()).days
    if 0 <= idx < len(buckets):
        buckets[idx]["count"] += 1


def severity_sql():
    """``Finding.effective_severity`` in SQL (needs the Vulnerability join).
    Exact: both severity columns are constrained to the known values."""
    from .findings import effective_severity_expr

    return effective_severity_expr()


def dashboard_aggregate(filters, *, user, group_by="Severity", range_value="Last 14 days"):
    """Aggregate findings for a dashboard widget.

    Two different time semantics live in this response:

    * ``total`` / ``by_severity`` / ``by_status`` / ``group_totals`` describe
      **current state**, matching ``filters`` only.
    * ``trend`` describes **activity within ``range_value``** (findings
      updated per day).

    ``scope`` states which filters produced ``total`` so the UI can label the
    number for what it is.
    """
    range_value = validate_range(range_value)
    q = _finding_query(filters, user)

    group_attr = {"Severity": "severity", "Status": "status", "Assignee": "assignee"}.get(group_by, "severity")
    start = range_start(range_value)
    end = datetime.now(timezone.utc)
    buckets = _day_buckets(start, end)
    # Counted in the database (v4.14.0): loading every finding took seconds
    # once an estate had tens of thousands.
    sev = severity_sql()
    rows = (
        q.with_entities(sev, Finding.status, Finding.assigned_to, func.count(Finding.id))
        .group_by(sev, Finding.status, Finding.assigned_to)
        .all()
    )
    assignee_ids = {r[2] for r in rows if r[2] is not None} if group_attr == "assignee" else set()
    usernames = (
        dict(db.session.query(User.id, User.username).filter(User.id.in_(assignee_ids)).all()) if assignee_ids else {}
    )
    total = 0
    by_severity, by_status, group_totals = {}, {}, {}
    for severity, status, assignee_id, count in rows:
        total += count
        by_severity[severity] = by_severity.get(severity, 0) + count
        by_status[status] = by_status.get(status, 0) + count
        group_value = {
            "severity": severity,
            "status": status,
            "assignee": usernames.get(assignee_id, "Unassigned") if assignee_id is not None else "Unassigned",
        }[group_attr]
        group_totals[group_value] = group_totals.get(group_value, 0) + count
    for (updated,) in q.with_entities(Finding.updated_at).filter(
        Finding.updated_at >= start, Finding.updated_at <= end
    ):
        _bucket_add(buckets, start, updated)

    get = filters.get if hasattr(filters, "get") else (lambda _k: None)
    return {
        "subject": "findings",
        "total": total,
        "by_severity": by_severity,
        "by_status": by_status,
        "group_by": group_by,
        "group_totals": group_totals,
        "scope": {
            "status": get("status") or None,
            "severity": get("severity") or None,
            "time_scoped": False,
            "describes": "current state, all time",
        },
        "trend": {
            "range": range_value,
            "start_date": start.date().isoformat(),
            "end_date": end.date().isoformat(),
            "buckets": buckets,
            "describes": f"findings updated in {range_value.lower()}",
        },
    }


def summary_counts(filters, *, user) -> dict:
    """{total, by_severity, by_status} over filtered findings (dashboard_summary reports)."""
    agg = dashboard_aggregate(filters, user=user)
    return {"total": agg["total"], "by_severity": agg["by_severity"], "by_status": agg["by_status"]}


def top_affected_packages(findings, limit: int = 10):
    """[{"name", "ecosystem", "open_count"}, ...]: packages with the most open
    findings. ``ecosystem`` is the system type the package was found on."""
    counts: dict[tuple[str, str | None], int] = {}
    for f in findings:
        if f.status not in OPEN_STATUSES or not f.package_name:
            continue
        key = (f.package_name, f.system.system_type if f.system else None)
        counts[key] = counts.get(key, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0][0].lower()))[:limit]
    return [{"name": name, "ecosystem": eco, "open_count": count} for (name, eco), count in ranked]


def executive_summary(filters, *, user, period_days: int = 14):
    """KPI + chart data for the executive_summary PDF layout, over findings.

    kpi: {total_open, critical_open, sla_compliance_pct, new_in_period}
    by_severity: {severity: count} over the filtered findings
    sla_status: {on_track, at_risk, breached} over open findings (accepted risk excluded)
    trend_buckets: findings updated per day
    top_components: most affected packages
    findings: the Finding objects (for the appendix)
    """
    from .findings import finding_sla_state
    from .sla import get_sla_policy

    findings = (
        _finding_query(filters, user)
        .options(
            selectinload(Finding.vulnerability),
            selectinload(Finding.system),
            selectinload(Finding.assignee),
        )
        .all()
    )
    policy = get_sla_policy()
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=period_days)
    trend_buckets = _day_buckets(start, end)
    by_severity: dict[str, int] = {}
    sla_status = {"on_track": 0, "at_risk": 0, "breached": 0}
    total_open = critical_open = new_in_period = 0
    for f in findings:
        sev = f.effective_severity or "Unknown"
        by_severity[sev] = by_severity.get(sev, 0) + 1
        if f.status in OPEN_STATUSES:
            total_open += 1
            critical_open += sev == "Critical"
            state = finding_sla_state(f, policy)
            if state == "breached":
                sla_status["breached"] += 1
            elif state == "due_soon":
                sla_status["at_risk"] += 1
            elif state == "on_track":
                sla_status["on_track"] += 1
            # "accepted": outside the SLA while the acceptance runs
        first_seen = _aware(f.first_seen_at)
        if first_seen and first_seen >= start:
            new_in_period += 1
        updated = _aware(f.updated_at)
        if updated and start <= updated <= end:
            _bucket_add(trend_buckets, start, updated)

    sla_total = sum(sla_status.values())
    return {
        "kpi": {
            "total_open": total_open,
            "critical_open": critical_open,
            "sla_compliance_pct": round(100.0 * sla_status["on_track"] / sla_total, 1) if sla_total else None,
            "new_in_period": new_in_period,
        },
        "by_severity": by_severity,
        "sla_status": sla_status,
        "trend_buckets": trend_buckets,
        "top_components": top_affected_packages(findings, limit=10),
        "period_days": period_days,
        "findings": findings,
    }


def risk_trends(filters, *, user):
    """Per product version and time bucket: open critical findings, overdue
    findings and a weighted risk score, over findings on systems that run the
    version (deployments). Products the user cannot see are left out."""
    from .sla import risk_acceptance_active
    from .team_scope import team_scope

    bucket = (filters.get("bucket") or "week").lower()
    if bucket not in {"day", "week", "month"}:
        raise ValueError("bucket must be one of day, week, month")
    start = parse_iso_datetime(filters.get("start_date"), field="start_date") or range_start(
        filters.get("range") or "Last 30 days"
    )
    end = parse_iso_datetime(filters.get("end_date"), field="end_date") or datetime.now(timezone.utc)
    if start > end:
        raise ValueError("start_date must be <= end_date")
    product_ids = parse_csv_ints(filters.get("product_ids"))
    product_version_ids = parse_csv_ints(filters.get("product_version_ids"))

    findings = _finding_query({}, user).filter(Finding.updated_at >= start, Finding.updated_at <= end).subquery()
    # Columns, not Finding objects: only these are read (v4.14.0).
    q = (
        db.session.query(
            Finding.updated_at,
            Finding.status,
            severity_sql().label("severity"),
            Finding.sla_due_at,
            Finding.risk_accepted,
            Finding.risk_accepted_until,
            Product.id,
            Product.name,
            ProductVersion.id,
            ProductVersion.version,
        )
        .join(findings, findings.c.id == Finding.id)
        .join(Vulnerability, Vulnerability.id == Finding.vulnerability_id)
        .join(SystemDeployment, SystemDeployment.system_id == Finding.system_id)
        .join(ProductVersion, ProductVersion.id == SystemDeployment.product_version_id)
        .join(Product, Product.id == ProductVersion.product_id)
    )
    q = team_scope(q, Product, user)
    if product_ids:
        q = q.filter(Product.id.in_(product_ids))
    if product_version_ids:
        q = q.filter(ProductVersion.id.in_(product_version_ids))

    now = datetime.now(timezone.utc)
    grouped = {}
    for finding in q.all():
        product_id, product_name, version_id, version = finding[6:10]
        updated = _aware(finding.updated_at)
        if bucket == "day":
            bucket_value = updated.strftime("%Y-%m-%d")
        elif bucket == "week":
            iso_year, iso_week, _ = updated.isocalendar()
            bucket_value = f"{iso_year}-W{iso_week:02d}"
        else:
            bucket_value = updated.strftime("%Y-%m")
        key = (product_id, version_id, bucket_value)
        entry = grouped.setdefault(
            key,
            {
                "product_id": product_id,
                "product_name": product_name,
                "product_version_id": version_id,
                "product_version": version,
                "bucket": bucket_value,
                "open_critical_count": 0,
                "overdue_sla_count": 0,
                "weighted_risk_score": 0,
            },
        )
        severity = finding.severity
        is_open = finding.status in OPEN_STATUSES
        if is_open and severity == "Critical":
            entry["open_critical_count"] += 1
        due = _aware(finding.sla_due_at)
        if is_open and due and due < now and not risk_acceptance_active(finding, now):
            entry["overdue_sla_count"] += 1
        if is_open:
            entry["weighted_risk_score"] += SEVERITY_WEIGHTS.get(severity, 0)

    rows = sorted(grouped.values(), key=lambda i: (i["product_name"] or "", i["product_version"] or "", i["bucket"]))
    top = sorted(
        rows, key=lambda i: (i["weighted_risk_score"], i["open_critical_count"], i["overdue_sla_count"]), reverse=True
    )[:5]
    return {
        "bucket": bucket,
        "start_date": start.isoformat(),
        "end_date": end.isoformat(),
        "items": rows,
        "top_risk_products": top,
    }


def _mean(values):
    return round(sum(values) / len(values), 1) if values else None


def _median(values):
    if not values:
        return None
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return round(ordered[mid], 1)
    return round((ordered[mid - 1] + ordered[mid]) / 2, 1)


OPEN_AGE_BUCKETS = (("0-7", 7), ("8-30", 30), ("31-90", 90), ("90+", None))


def remediation_metrics(filters, *, user):
    """Remediation velocity over findings: time to remediate (``resolved_at``
    minus ``first_seen_at``) for findings resolved in the range, and the age
    of open findings since first seen."""
    range_value = validate_range(filters.get("range") or "Last 90 days")
    start = range_start(range_value)
    now = datetime.now(timezone.utc)
    base = _finding_query(filters, user, drop=("page", "page_size", "status", "range"))
    sev = func.coalesce(Finding.severity_override, Vulnerability.severity)

    resolved_days_all, resolved_by_severity = [], {}
    for first_seen, resolved_at, severity in base.filter(
        Finding.resolved_at.isnot(None),
        Finding.resolved_at >= start,
    ).with_entities(Finding.first_seen_at, Finding.resolved_at, sev):
        if not first_seen:
            continue
        days = max((_aware(resolved_at) - _aware(first_seen)).total_seconds() / 86400.0, 0.0)
        resolved_days_all.append(days)
        resolved_by_severity.setdefault(severity, []).append(days)

    open_rows = base.filter(Finding.status.in_(list(OPEN_STATUSES))).with_entities(Finding.first_seen_at, sev).all()
    open_age_buckets = {label: 0 for label, _ in OPEN_AGE_BUCKETS}
    open_age_by_severity = {}
    for first_seen, severity in open_rows:
        if not first_seen:
            continue
        age_days = max((now - _aware(first_seen)).total_seconds() / 86400.0, 0.0)
        for label, upper in OPEN_AGE_BUCKETS:
            if upper is None or age_days <= upper:
                open_age_buckets[label] += 1
                open_age_by_severity.setdefault(severity, {b: 0 for b, _ in OPEN_AGE_BUCKETS})[label] += 1
                break

    return {
        "subject": "findings",
        "range": range_value,
        "start_date": start.isoformat(),
        "resolved": {
            "count": len(resolved_days_all),
            "mttr_days_avg": _mean(resolved_days_all),
            "mttr_days_median": _median(resolved_days_all),
            "by_severity": {
                severity: {"count": len(days), "mttr_days_avg": _mean(days), "mttr_days_median": _median(days)}
                for severity, days in sorted(resolved_by_severity.items())
            },
        },
        "open": {
            "count": len(open_rows),
            "age_buckets": open_age_buckets,
            "age_buckets_by_severity": open_age_by_severity,
        },
    }
