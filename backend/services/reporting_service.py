from __future__ import annotations

import re
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone

from sqlalchemy import desc

from ..database import db
from ..models import Product, ProductVersion, Vulnerability, VulnerabilityVersion
from ..services.vulnerability_query import build_vulnerability_query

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
        f"Unsupported range {range_value!r}. Use 'Last N days', "
        + ", ".join(repr(n) for n in NAMED_RANGES)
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


def dashboard_aggregate(filters, *, group_by="severity", range_value="Last 14 days", base_query=None):
    """Aggregate vulnerabilities for a dashboard widget.

    Two different time semantics live in this response, and conflating them is
    what made the dashboard show three different totals for one database:

    * ``total`` / ``by_severity`` / ``by_status`` / ``group_totals`` describe
      **current state**, matching ``filters`` only. "How many open
      vulnerabilities are there" must not exclude one raised eight months ago.
    * ``trend`` describes **activity within ``range_value``**.

    ``scope`` states which filters produced ``total`` so the UI can label the
    number for what it is instead of calling a status-filtered count "Total".

    ``base_query`` must already be team-scoped by the caller; the unscoped
    fallback exists only for internal callers with no user context.
    """
    range_value = validate_range(range_value)
    base = base_query if base_query is not None else Vulnerability.query
    q, _ = build_vulnerability_query(filters, base_query=base)
    total = q.count()

    rows = q.with_entities(
        Vulnerability.id,
        Vulnerability.severity,
        Vulnerability.status,
        Vulnerability.assigned_to,
        Vulnerability.updated_at,
    ).all()

    by_severity = {}
    by_status = {}
    group_totals = {}
    group_attr = {
        "Severity": "severity",
        "Status": "status",
        "Assignee": "assigned_to",
    }.get(group_by, "severity")

    start = range_start(range_value)
    end = datetime.now(timezone.utc)
    days = max(1, (end.date() - start.date()).days + 1)
    buckets = [{"date": (start.date() + timedelta(days=i)).isoformat(), "count": 0} for i in range(days)]

    for _, severity, status, assigned_to, updated_at in rows:
        severity_key = severity or "Unknown"
        status_key = status or "Unknown"
        by_severity[severity_key] = by_severity.get(severity_key, 0) + 1
        by_status[status_key] = by_status.get(status_key, 0) + 1

        group_value = {
            "severity": severity_key,
            "status": status_key,
            "assigned_to": str(assigned_to) if assigned_to is not None else "Unassigned",
        }[group_attr]
        group_totals[group_value] = group_totals.get(group_value, 0) + 1

        if updated_at:
            updated_dt = updated_at if isinstance(updated_at, datetime) else datetime.fromisoformat(str(updated_at))
            if start <= updated_dt <= end:
                idx = (updated_dt.date() - start.date()).days
                if 0 <= idx < len(buckets):
                    buckets[idx]["count"] += 1

    status_filter = filters.get("status") if hasattr(filters, "get") else None
    severity_filter = filters.get("severity") if hasattr(filters, "get") else None

    return {
        "total": total,
        "by_severity": by_severity,
        "by_status": by_status,
        "group_by": group_by,
        "group_totals": group_totals,
        # What `total` actually counts. The UI renders this next to the number
        # so a status-filtered count is never presented as an overall total.
        "scope": {
            "status": status_filter or None,
            "severity": severity_filter or None,
            "time_scoped": False,
            "describes": "current state, all time",
        },
        "trend": {
            "range": range_value,
            "start_date": start.date().isoformat(),
            "end_date": end.date().isoformat(),
            "buckets": buckets,
            "describes": f"records updated in {range_value.lower()}",
        },
    }


def top_affected_components(vulns, limit: int = 10):
    """Return [{"name", "ecosystem", "open_count"}, ...] for the components
    with the most open vulnerabilities in ``vulns``.

    Operates on already-loaded `Vulnerability` objects so we don't re-query
    in different request contexts (works for both sync and Celery paths).
    """
    counts: dict[tuple[str, str | None], int] = {}
    for v in vulns:
        if (v.status or "") not in OPEN_STATUSES:
            continue
        for link in v.affected_components or []:
            comp = link.component
            if comp is None or not comp.name:
                continue
            key = (comp.name, comp.ecosystem)
            counts[key] = counts.get(key, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0][0].lower()))[:limit]
    return [
        {"name": name, "ecosystem": ecosystem, "open_count": count}
        for (name, ecosystem), count in ranked
    ]


def executive_summary(filters, *, period_days: int = 14, base_query=None):
    """Compute KPI + chart data for the F17 executive_summary PDF layout.

    Returns a dict with:
      kpi: {total_open, critical_open, sla_compliance_pct, new_in_period}
      by_severity: {severity: count}  — over the filtered set
      sla_status: {on_track, at_risk, breached}  — open vulns only
      trend_buckets: [{date, count}, ...]  — vulns updated per day
      top_components: [{name, ecosystem, open_count}, ...]  — top-10 by open vuln count
      period_days: int
    """
    from .sla import compute_sla_state, get_sla_policy

    base = base_query if base_query is not None else Vulnerability.query
    q, _ = build_vulnerability_query(filters or {}, base_query=base)
    vulns = q.all()

    cutoff = datetime.now(timezone.utc) - timedelta(days=period_days)
    by_severity: dict[str, int] = {}
    sla_status = {"on_track": 0, "at_risk": 0, "breached": 0}
    total_open = 0
    critical_open = 0
    new_in_period = 0
    policy = get_sla_policy()

    for v in vulns:
        sev = v.severity or "Unknown"
        by_severity[sev] = by_severity.get(sev, 0) + 1

        is_open = (v.status or "") in OPEN_STATUSES
        if is_open:
            total_open += 1
            if sev == "Critical":
                critical_open += 1
            state = compute_sla_state(v, policy=policy)
            if state == "accepted":
                pass  # outside the SLA while the acceptance runs
            elif state == "breached":
                sla_status["breached"] += 1
            elif state == "due_soon":
                sla_status["at_risk"] += 1
            else:
                sla_status["on_track"] += 1

        created = v.created_at
        if created and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        if created and created >= cutoff:
            new_in_period += 1

    sla_total = sum(sla_status.values())
    sla_compliance_pct = round(100.0 * sla_status["on_track"] / sla_total, 1) if sla_total else None

    # Trend: vulns updated per day across the period window.
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=period_days)
    days = max(1, (end.date() - start.date()).days + 1)
    trend_buckets = [
        {"date": (start.date() + timedelta(days=i)).isoformat(), "count": 0}
        for i in range(days)
    ]
    for v in vulns:
        upd = v.updated_at
        if upd is None:
            continue
        if upd.tzinfo is None:
            upd = upd.replace(tzinfo=timezone.utc)
        if start <= upd <= end:
            idx = (upd.date() - start.date()).days
            if 0 <= idx < len(trend_buckets):
                trend_buckets[idx]["count"] += 1

    return {
        "kpi": {
            "total_open": total_open,
            "critical_open": critical_open,
            "sla_compliance_pct": sla_compliance_pct,
            "new_in_period": new_in_period,
        },
        "by_severity": by_severity,
        "sla_status": sla_status,
        "trend_buckets": trend_buckets,
        "top_components": top_affected_components(vulns, limit=10),
        "period_days": period_days,
        "vulns": vulns,
    }


def _as_utc(value):
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def risk_trends(filters, *, base_query=None):
    """Bucketed trend rows. ``base_query`` (team-scoped) restricts which
    vulnerabilities — and therefore which product names — appear."""
    bucket = (filters.get("bucket") or "week").lower()
    if bucket not in {"day", "week", "month"}:
        raise ValueError("bucket must be one of day, week, month")

    start = parse_iso_datetime(filters.get("start_date"), field="start_date") or range_start(filters.get("range") or "Last 30 days")
    end = parse_iso_datetime(filters.get("end_date"), field="end_date") or datetime.now(timezone.utc)
    if start > end:
        raise ValueError("start_date must be <= end_date")

    product_ids = parse_csv_ints(filters.get("product_ids"))
    product_version_ids = parse_csv_ints(filters.get("product_version_ids"))

    q = (
        db.session.query(
            Vulnerability.updated_at,
            Vulnerability.severity,
            Vulnerability.status,
            Vulnerability.sla_due_at,
            Vulnerability.risk_accepted,
            Vulnerability.risk_accepted_until,
            Product.id,
            Product.name,
            ProductVersion.id,
            ProductVersion.version,
        )
        .select_from(Vulnerability)
        .join(VulnerabilityVersion, VulnerabilityVersion.vulnerability_id == Vulnerability.id)
        .join(ProductVersion, ProductVersion.id == VulnerabilityVersion.product_version_id)
        .join(Product, Product.id == ProductVersion.product_id)
        .filter(Vulnerability.updated_at >= start)
        .filter(Vulnerability.updated_at <= end)
    )

    if base_query is not None:
        q = q.filter(Vulnerability.id.in_(base_query.with_entities(Vulnerability.id)))
    if product_ids:
        q = q.filter(Product.id.in_(product_ids))
    if product_version_ids:
        q = q.filter(ProductVersion.id.in_(product_version_ids))

    rows = q.all()
    now = datetime.now(timezone.utc)
    grouped = {}

    from .sla import risk_acceptance_active

    for (updated_at, severity, status, sla_due_at, risk_accepted, risk_accepted_until,
         product_id, product_name, product_version_id, product_version) in rows:
        accepted = risk_acceptance_active(
            SimpleNamespace(risk_accepted=risk_accepted, risk_accepted_until=risk_accepted_until), now,
        )
        if not updated_at:
            continue
        if bucket == "day":
            bucket_value = updated_at.strftime("%Y-%m-%d")
        elif bucket == "week":
            iso_year, iso_week, _ = updated_at.isocalendar()
            bucket_value = f"{iso_year}-W{iso_week:02d}"
        else:
            bucket_value = updated_at.strftime("%Y-%m")

        key = (product_id, product_version_id, bucket_value)
        entry = grouped.get(key)
        if entry is None:
            entry = {
                "product_id": product_id,
                "product_name": product_name,
                "product_version_id": product_version_id,
                "product_version": product_version,
                "bucket": bucket_value,
                "open_critical_count": 0,
                "overdue_sla_count": 0,
                "weighted_risk_score": 0,
            }
            grouped[key] = entry

        is_open = status in OPEN_STATUSES
        if is_open and severity == "Critical":
            entry["open_critical_count"] += 1
        if is_open and not accepted and sla_due_at and _as_utc(sla_due_at) < now:
            entry["overdue_sla_count"] += 1
        entry["weighted_risk_score"] += SEVERITY_WEIGHTS.get(severity, 0)

    trend_rows = sorted(grouped.values(), key=lambda item: (item["product_name"] or "", item["product_version"] or "", item["bucket"]))
    top_risk = sorted(trend_rows, key=lambda item: (item["weighted_risk_score"], item["open_critical_count"], item["overdue_sla_count"]), reverse=True)[:5]
    return {
        "bucket": bucket,
        "start_date": start.isoformat(),
        "end_date": end.isoformat(),
        "items": trend_rows,
        "top_risk_products": top_risk,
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


def remediation_metrics(filters, *, base_query=None):
    """Remediation-velocity metrics: MTTR and open-vulnerability aging.

    MTTR is computed from ``resolved_at`` (stamped on the transition into
    Resolved/Closed) minus ``created_at``, over vulns resolved inside the
    requested range. Open aging buckets days-since-creation for currently
    Open / In Progress vulns. ``base_query`` should already be team-scoped.
    """
    range_value = filters.get("range") or "Last 90 days"
    start = range_start(range_value)
    now = datetime.now(timezone.utc)

    base = base_query if base_query is not None else Vulnerability.query

    resolved = (
        base.filter(
            Vulnerability.resolved_at.isnot(None),
            Vulnerability.resolved_at >= start,
        )
        .all()
    )

    resolved_days_all = []
    resolved_by_severity = {}
    for vuln in resolved:
        if not vuln.created_at:
            continue
        days = max((vuln.resolved_at - vuln.created_at).total_seconds() / 86400.0, 0.0)
        resolved_days_all.append(days)
        resolved_by_severity.setdefault(vuln.severity, []).append(days)

    open_vulns = base.filter(Vulnerability.status.in_(list(OPEN_STATUSES))).all()
    open_age_buckets = {label: 0 for label, _ in OPEN_AGE_BUCKETS}
    open_age_by_severity = {}
    for vuln in open_vulns:
        if not vuln.created_at:
            continue
        age_days = max((now - vuln.created_at).total_seconds() / 86400.0, 0.0)
        for label, upper in OPEN_AGE_BUCKETS:
            if upper is None or age_days <= upper:
                open_age_buckets[label] += 1
                severity_buckets = open_age_by_severity.setdefault(
                    vuln.severity, {bucket_label: 0 for bucket_label, _ in OPEN_AGE_BUCKETS}
                )
                severity_buckets[label] += 1
                break

    return {
        "range": range_value,
        "start_date": start.isoformat(),
        "resolved": {
            "count": len(resolved_days_all),
            "mttr_days_avg": _mean(resolved_days_all),
            "mttr_days_median": _median(resolved_days_all),
            "by_severity": {
                severity: {
                    "count": len(days),
                    "mttr_days_avg": _mean(days),
                    "mttr_days_median": _median(days),
                }
                for severity, days in sorted(resolved_by_severity.items())
            },
        },
        "open": {
            "count": len(open_vulns),
            "age_buckets": open_age_buckets,
            "age_buckets_by_severity": open_age_by_severity,
        },
    }
