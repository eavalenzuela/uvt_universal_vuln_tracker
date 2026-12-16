"""Findings implied by deployments (v4 step 7).

A system that runs a version of one of our apps (``system_deployments``) is
exposed to every vulnerability linked to that version as affecting it
(``vulnerability_versions.affected``, and not marked "Mitigated" or "Not
Applicable" there). This module keeps the system's findings in step with
that:

* exposed and no finding yet: a finding is created, source
  ``deployment:<App> <version>``, with its SLA from the policy;
* exposed again after a deployment finding was Resolved (the system went
  back to an affected version, or someone resolved it while the version still
  runs): reopened with a fresh SLA clock;
* no longer exposed (the system moved to a fixed version, the deployment or
  version was removed, the link was marked not affected): open findings whose
  source is a deployment are resolved.

Findings from other sources (a scanner, a person) are never changed here:
if a scanner also reports the vulnerability, the scanner owns that finding.
Closed is a human decision (e.g. a false positive) and is left alone.

A team's own advisory (a vulnerability with a team) only becomes a finding on
that team's systems; CVEs are shared and apply to every team's systems.

Like scanner imports, this does not fire per-finding notifications; the
scheduled scan picks up anything overdue or High/Critical. Nothing here
commits.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Iterable

from ..database import db
from ..models import (
    Finding,
    FindingObservation,
    ProductVersion,
    System,
    SystemDeployment,
    Vulnerability,
    VulnerabilityVersion,
)
from ..models.findings import OPEN_FINDING_STATUSES
from .audit import log_audit_event
from .findings import resolve_finding_sla_days

DEPLOYMENT_SOURCE_PREFIX = "deployment:"
# A link in one of these states is tracked at app level but does not expose
# the systems running that version.
NOT_EXPOSING_MITIGATION = ("Mitigated", "Not Applicable")


@dataclass
class DeploymentSyncResult:
    created: int = 0
    reopened: int = 0
    resolved: int = 0

    def as_dict(self) -> dict:
        return {
            "findings_created": self.created,
            "findings_reopened": self.reopened,
            "findings_resolved": self.resolved,
        }

    def add(self, other: "DeploymentSyncResult") -> None:
        self.created += other.created
        self.reopened += other.reopened
        self.resolved += other.resolved


def deployment_source(product_version: ProductVersion) -> str:
    product = getattr(product_version, "product", None)
    name = getattr(product, "name", None) or "app"
    return f"{DEPLOYMENT_SOURCE_PREFIX}{name} {product_version.version}"[:120]


def is_deployment_source(source: str | None) -> bool:
    return bool(source) and source.startswith(DEPLOYMENT_SOURCE_PREFIX)


def _exposures(system_ids: list[int]) -> dict[int, dict[int, int]]:
    """{system_id: {vulnerability_id: product_version_id}} for the given
    systems; when two deployed versions expose the same vulnerability, the
    earlier deployment names it."""
    if not system_ids:
        return {}
    rows = (
        db.session.query(
            SystemDeployment.system_id, VulnerabilityVersion.vulnerability_id, SystemDeployment.product_version_id
        )
        .join(VulnerabilityVersion, VulnerabilityVersion.product_version_id == SystemDeployment.product_version_id)
        .filter(
            SystemDeployment.system_id.in_(system_ids),
            VulnerabilityVersion.affected.is_(True),
            ~VulnerabilityVersion.mitigation_status.in_(NOT_EXPOSING_MITIGATION),
        )
        .order_by(SystemDeployment.id)
        .all()
    )
    out: dict[int, dict[int, int]] = {}
    for system_id, vuln_id, pv_id in rows:
        out.setdefault(system_id, {}).setdefault(vuln_id, pv_id)
    return out


def sync_deployment_findings(
    system_ids: Iterable[int], *, actor_id: int | None = None, now: datetime | None = None
) -> DeploymentSyncResult:
    """Bring the deployment findings of these systems in line with what they
    run. Safe to call repeatedly: a second call changes nothing."""
    now = now or datetime.now(timezone.utc)
    result = DeploymentSyncResult()
    ids = sorted({int(i) for i in system_ids if i is not None})
    if not ids:
        return result
    db.session.flush()  # see deployments/links added earlier in this request
    exposures = _exposures(ids)
    systems = {s.id: s for s in System.query.filter(System.id.in_(ids)).all()}
    vuln_ids = {v for per in exposures.values() for v in per}
    vulns = {v.id: v for v in Vulnerability.query.filter(Vulnerability.id.in_(vuln_ids)).all()} if vuln_ids else {}
    pv_ids = {pv for per in exposures.values() for pv in per.values()}
    versions = {pv.id: pv for pv in ProductVersion.query.filter(ProductVersion.id.in_(pv_ids)).all()} if pv_ids else {}
    findings_by_system: dict[int, dict[int, Finding]] = {}
    for f in Finding.query.filter(Finding.system_id.in_(ids)).all():
        findings_by_system.setdefault(f.system_id, {})[f.vulnerability_id] = f

    for system_id in ids:
        system = systems.get(system_id)
        if system is None:
            continue
        existing = findings_by_system.get(system_id, {})
        exposed: dict[int, int] = {}
        for vuln_id, pv_id in exposures.get(system_id, {}).items():
            vuln = vulns.get(vuln_id)
            # A team's own advisory stays inside that team.
            if vuln is None or (vuln.team_id is not None and vuln.team_id != system.team_id):
                continue
            exposed[vuln_id] = pv_id

        for vuln_id, pv_id in exposed.items():
            vuln, pv = vulns[vuln_id], versions[pv_id]
            source = deployment_source(pv)
            finding = existing.get(vuln_id)
            if finding is None:
                finding = Finding(
                    vulnerability_id=vuln_id,
                    system_id=system_id,
                    team_id=system.team_id,
                    status="Open",
                    first_seen_at=now,
                    last_seen_at=now,
                    created_by=actor_id,
                    source=source,
                )
                finding.vulnerability = vuln
                finding.system = system
                db.session.add(finding)
                finding.sla_due_at = now + timedelta(days=resolve_finding_sla_days(finding))
                action = "finding.create"
                result.created += 1
            elif finding.status == "Resolved" and is_deployment_source(finding.source):
                finding.status = "Open"
                finding.resolved_at = None
                finding.last_seen_at = now
                finding.source = source
                # Like a scanner regression: a fresh clock, not already overdue.
                finding.sla_due_at = now + timedelta(days=resolve_finding_sla_days(finding))
                action = "finding.reopened"
                result.reopened += 1
            else:
                continue  # already open, Closed by a person, or owned by another source
            db.session.flush()
            db.session.add(
                FindingObservation(
                    finding_id=finding.id,
                    source=source,
                    source_ref=f"product_version:{pv_id}",
                    observed_at=now,
                )
            )
            db.session.add(
                log_audit_event(
                    actor_id=actor_id,
                    action=action,
                    resource="findings",
                    record_id=finding.id,
                    team_id=finding.team_id,
                    new_values={
                        "vulnerability_id": vuln_id,
                        "cve_id": vuln.cve_id,
                        "system_id": system_id,
                        "product_version_id": pv_id,
                        "source": source,
                    },
                )
            )

        for vuln_id, finding in existing.items():
            if vuln_id in exposed or finding.status not in OPEN_FINDING_STATUSES:
                continue
            if not is_deployment_source(finding.source):
                continue
            # Unlike a scanner gap, this is certain: nothing the system runs is
            # affected any more, so an accepted risk is resolved too.
            finding.status = "Resolved"
            finding.resolved_at = now
            db.session.add(
                log_audit_event(
                    actor_id=actor_id,
                    action="finding.auto_resolved",
                    resource="findings",
                    record_id=finding.id,
                    team_id=finding.team_id,
                    new_values={"reason": "the system no longer runs an affected version", "source": finding.source},
                )
            )
            result.resolved += 1
    return result


def systems_running(product_version_ids: Iterable[int]) -> list[int]:
    ids = [int(i) for i in product_version_ids if i is not None]
    if not ids:
        return []
    rows = (
        db.session.query(SystemDeployment.system_id)
        .filter(SystemDeployment.product_version_id.in_(ids))
        .distinct()
        .all()
    )
    return [r[0] for r in rows]


def sync_for_product_versions(
    product_version_ids: Iterable[int], *, actor_id: int | None = None
) -> DeploymentSyncResult:
    """After a version's vulnerability links change: sync every system running it."""
    return sync_deployment_findings(systems_running(product_version_ids), actor_id=actor_id)


def sync_all_deployment_findings(*, actor_id: int | None = None, batch_size: int = 200) -> DeploymentSyncResult:
    """Every system that runs something or still has an open deployment
    finding (catches links changed by any path, and the first run after the
    upgrade to v4.9.0)."""
    deployed = {r[0] for r in db.session.query(SystemDeployment.system_id).distinct().all()}
    lingering = {
        r[0]
        for r in db.session.query(Finding.system_id)
        .filter(Finding.source.like(f"{DEPLOYMENT_SOURCE_PREFIX}%"), Finding.status.in_(OPEN_FINDING_STATUSES))
        .distinct()
        .all()
    }
    ids = sorted(deployed | lingering)
    total = DeploymentSyncResult()
    for start in range(0, len(ids), batch_size):
        total.add(sync_deployment_findings(ids[start : start + batch_size], actor_id=actor_id))
    return total
