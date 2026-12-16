"""The vulnerability catalog's view of findings and app versions.

A vulnerability is a CVE (or a scanner's non-CVE finding type); how much it
matters to *this* organisation is the findings on its systems and the app
versions it affects. These helpers add those numbers to the catalog list and
detail, scoped to the caller's teams, so one team never learns how many
systems another team has.
"""

from __future__ import annotations

from sqlalchemy import func

from ..database import db
from ..models import Finding, Product, ProductVersion, VulnerabilityVersion
from ..models.findings import OPEN_FINDING_STATUSES
from .team_scope import team_scope

# Sorts the catalog offers on top of the plain vulnerability columns.
CATALOG_SORTS = {"open_findings", "affected_systems"}


def open_finding_stats_subquery(user):
    """(vulnerability_id, open_findings, affected_systems) over the caller's
    unresolved findings; vulnerabilities without any are absent."""
    q = db.session.query(
        Finding.vulnerability_id.label("vulnerability_id"),
        func.count(Finding.id).label("open_findings"),
        func.count(func.distinct(Finding.system_id)).label("affected_systems"),
    ).filter(Finding.status.in_(OPEN_FINDING_STATUSES))
    return team_scope(q, Finding, user).group_by(Finding.vulnerability_id).subquery()


def finding_stats_for(vuln_ids, user) -> dict[int, dict]:
    """Per-vulnerability finding numbers for one page of the catalog."""
    ids = [int(i) for i in vuln_ids]
    if not ids:
        return {}
    q = db.session.query(
        Finding.vulnerability_id,
        Finding.status,
        func.count(Finding.id),
    ).filter(Finding.vulnerability_id.in_(ids))
    rows = team_scope(q, Finding, user).group_by(Finding.vulnerability_id, Finding.status).all()
    out: dict[int, dict] = {}
    for vuln_id, status, count in rows:
        entry = out.setdefault(vuln_id, {"open_findings": 0, "total_findings": 0, "affected_systems": 0})
        entry["total_findings"] += count
        if status in OPEN_FINDING_STATUSES:
            entry["open_findings"] += count
    # Distinct systems across both open statuses needs its own count (a system
    # can have one Open and one In Progress finding for the same CVE).
    systems = (
        team_scope(
            db.session.query(Finding.vulnerability_id, func.count(func.distinct(Finding.system_id))).filter(
                Finding.vulnerability_id.in_(ids), Finding.status.in_(OPEN_FINDING_STATUSES)
            ),
            Finding,
            user,
        )
        .group_by(Finding.vulnerability_id)
        .all()
    )
    for vuln_id, n in systems:
        out.setdefault(vuln_id, {"open_findings": 0, "total_findings": 0, "affected_systems": 0})[
            "affected_systems"
        ] = n
    return out


def affected_version_counts(vuln_ids, user) -> dict[int, int]:
    """How many visible app versions each vulnerability is marked as affecting."""
    ids = [int(i) for i in vuln_ids]
    if not ids:
        return {}
    q = (
        db.session.query(VulnerabilityVersion.vulnerability_id, func.count(VulnerabilityVersion.id))
        .join(ProductVersion, ProductVersion.id == VulnerabilityVersion.product_version_id)
        .join(Product, Product.id == ProductVersion.product_id)
        .filter(VulnerabilityVersion.vulnerability_id.in_(ids), VulnerabilityVersion.affected.is_(True))
    )
    return dict(team_scope(q, Product, user).group_by(VulnerabilityVersion.vulnerability_id).all())


def catalog_export_query(filters, user):
    """Vulnerabilities for a catalog report: the list filters, plus
    ``in_environment=true`` (only CVEs with open findings on the user's
    systems), scoped like GET /api/vulnerabilities. Bad filters raise
    ValueError. Catalog sorts are list-only; reports keep the default order."""
    from ..api.validation import ValidationError, parse_query_bool
    from ..models import Vulnerability
    from .vulnerability_query import build_vulnerability_query

    params = {k: v for k, v in dict(filters or {}).items() if k not in ("page", "page_size")}
    try:
        in_environment = parse_query_bool(params.pop("in_environment", None), field="in_environment") or False
    except ValidationError as exc:
        raise ValueError(exc.error) from exc
    if params.get("sort") in CATALOG_SORTS:
        params.pop("sort")
    q, _ = build_vulnerability_query(
        params,
        base_query=team_scope(Vulnerability.query, Vulnerability, user, allow_null_team=True),
    )
    if in_environment:
        stats = open_finding_stats_subquery(user)
        q = q.join(stats, stats.c.vulnerability_id == Vulnerability.id)
    return q
