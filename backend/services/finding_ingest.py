"""Turn scanner and webhook results into systems and findings (v4 step 3).

Each normalized result names a vulnerability (CVE, or a scanner advisory
without one) and, when the source knows it, the asset it was seen on. The
asset is matched to a system in the importing team by its identifier
(hostname/FQDN, image reference, or IP), creating the system if needed, and
the finding for (vulnerability, system) is created or refreshed:

* new: first/last seen now, SLA from the policy, an observation row;
* seen again: last seen, package details and source refreshed;
* seen again after being Resolved: reopened with a fresh SLA clock (Closed is
  a human decision, e.g. a false positive, and is left alone);
* optionally, open findings from the same scanner on a scanned system that the
  new scan no longer reports are resolved.

Imports deliberately do not fire per-finding notification events: one scan can
create thousands. The scheduled scan picks up anything overdue or High/Critical.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import tuple_
from sqlalchemy.orm import selectinload

from ..database import db
from ..models import Finding, FindingEvidence, FindingObservation, System, Vulnerability
from ..models.findings import OPEN_FINDING_STATUSES
from ..models.systems import SystemAlias
from .audit import log_audit_event
from .finding_evidence import record_evidence, retire_evidence
from .findings import resolve_finding_sla_days, system_identifier, system_product_ids
from .sla import get_sla_policy
from .vuln_ingest import AssetRef, NormalizedVuln, _find_existing, _upsert_vulnerability_no_commit, attach_finding

_MAX_RAW_OBSERVATION_KEYS = 50
# Results handled between flushes (and per existing-finding lookup).
_CHUNK = 500


@dataclass
class IngestResult:
    vulnerabilities: int = 0
    systems_created: int = 0
    systems_matched: int = 0
    findings_created: int = 0
    findings_updated: int = 0
    findings_reopened: int = 0
    findings_resolved: int = 0
    results_without_system: int = 0
    evidence_retired: int = 0
    resolved_ids: list[int] = field(default_factory=list)
    system_ids: set[int] = field(default_factory=set)

    def as_dict(self) -> dict:
        return {
            "vulnerabilities_ingested": self.vulnerabilities,
            "systems_covered": len(self.system_ids),
            "evidence_retired": self.evidence_retired,
            "systems_created": self.systems_created,
            "systems_matched": self.systems_matched,
            "findings_created": self.findings_created,
            "findings_updated": self.findings_updated,
            "findings_reopened": self.findings_reopened,
            "findings_resolved": self.findings_resolved,
            "results_without_system": self.results_without_system,
        }


def _clean_ips(values) -> list[str]:
    out = []
    for value in values or ():
        try:
            out.append(str(ipaddress.ip_address(str(value).strip())))
        except ValueError:
            continue
    return out


_CLOUD_FIELDS = (
    ("cloud_provider", 32),
    ("cloud_account_id", 64),
    ("cloud_region", 32),
    ("cloud_resource_type", 120),
    ("cloud_resource_id", 1024),
)


def _asset_identifier(asset: AssetRef) -> str | None:
    ident = system_identifier(
        asset.system_type,
        hostname=asset.hostname,
        fqdn=asset.fqdn,
        image_ref=asset.image_ref,
        identifier=asset.identifier,
    )
    if ident:
        return ident
    ips = _clean_ips(asset.ip_addresses)
    return ips[0] if ips else (asset.name.strip().lower()[:500] if asset.name else None)


class SystemResolver:
    """Match or create systems for one import, within one team."""

    def __init__(self, team_id: int | None, result: IngestResult, *, actor_id: int | None):
        self.team_id = team_id
        self.result = result
        self.actor_id = actor_id
        self._cache: dict[tuple[str, str], System] = {}

    def _match(self, system_type, identifier):
        system = System.query.filter_by(team_id=self.team_id, system_type=system_type, identifier=identifier).first()
        if system is not None:
            return system
        alias = db.session.get(SystemAlias, (self.team_id, system_type, identifier))
        if alias:
            return System.query.filter_by(id=alias.system_id, team_id=self.team_id).first()
        return None

    def resolve(self, asset: AssetRef | None, now: datetime, *, create: bool = True) -> System | None:
        if asset is None or self.team_id is None:
            return None
        ident = _asset_identifier(asset)
        if not ident:
            return None
        key = (asset.system_type, ident)
        system = self._cache.get(key)
        if system is None:
            system = self._match(asset.system_type, ident)
            if system is None and asset.system_type in ("host", "vm"):
                # A host seen by IP before its name was known (or vice versa).
                ips = _clean_ips(asset.ip_addresses)
                if ips and ident != ips[0]:
                    system = self._match(asset.system_type, ips[0])
            if system is None and not create:
                return None
            if system is None:
                system = System(
                    name=(asset.display_name or ident)[:255],
                    system_type=asset.system_type,
                    identifier=ident,
                    hostname=(asset.hostname or None) and asset.hostname[:255],
                    fqdn=(asset.fqdn or None) and asset.fqdn[:255],
                    ip_addresses=_clean_ips(asset.ip_addresses),
                    image_ref=(asset.image_ref or None) and asset.image_ref[:500],
                    description=f"OS: {asset.operating_system}" if asset.operating_system else None,
                    team_id=self.team_id,
                    created_by=self.actor_id,
                    **{
                        attr: str(getattr(asset, attr))[:limit] for attr, limit in _CLOUD_FIELDS if getattr(asset, attr)
                    },
                )
                db.session.add(system)
                db.session.flush()
                db.session.add(
                    log_audit_event(
                        actor_id=self.actor_id,
                        action="system.create",
                        resource="systems",
                        record_id=system.id,
                        team_id=self.team_id,
                        new_values={"name": system.name, "identifier": ident, "source": "import"},
                    )
                )
                self.result.systems_created += 1
            else:
                self.result.systems_matched += 1
                # Learn identifiers the scanner reports that we did not have.
                known = set(system.ip_addresses or [])
                new_ips = [ip for ip in _clean_ips(asset.ip_addresses) if ip not in known]
                if new_ips:
                    system.ip_addresses = list(known | set(new_ips))[:100]
                if asset.fqdn and not system.fqdn:
                    system.fqdn = asset.fqdn[:255]
                if asset.hostname and not system.hostname:
                    system.hostname = asset.hostname[:255]
                if asset.image_ref:
                    system.image_ref = asset.image_ref[:500]  # e.g. the digest now behind a tag
                for attr, limit in _CLOUD_FIELDS:
                    if getattr(asset, attr) and not getattr(system, attr):
                        setattr(system, attr, str(getattr(asset, attr))[:limit])
            self._cache[key] = system
        system.last_seen_at = now
        self.result.system_ids.add(system.id)
        return system


def _raw(normalized: NormalizedVuln) -> dict | None:
    raw = normalized.raw_payload
    if not isinstance(raw, dict):
        return None
    return {k: raw[k] for k in list(raw)[:_MAX_RAW_OBSERVATION_KEYS]}


class _IngestRun:
    """What one import already knows, so each result costs a few statements
    rather than a dozen: vulnerabilities upserted once per run, existing
    findings fetched per chunk, the SLA policy and each system's products
    read once, and one flush per chunk (v4.14.0)."""

    def __init__(self, *, source: str, source_ref: str | None, now: datetime, actor_id: int | None):
        self.seen: set[FindingEvidence] = set()
        self.retired = 0
        self.resolved_ids: list[int] = []
        self.source = source[:120]
        self.source_ref = source_ref
        self.now = now
        self.actor_id = actor_id
        self.policy = get_sla_policy()
        self.findings: dict[tuple[int, int], Finding | None] = {}
        self.product_ids: dict[int, set[int]] = {}
        self.pending_audit: list[tuple[Finding, str, dict]] = []

    def prefetch(self, pairs: Iterable[tuple[int, int]]) -> None:
        missing = {pair for pair in pairs if pair not in self.findings}
        if not missing:
            return
        # A batch contains at most _CHUNK pairs. Lock only the exact
        # findings being refreshed, not the cross product of systems and CVEs.
        rows = (
            Finding.query.options(selectinload(Finding.evidence))
            .filter(tuple_(Finding.vulnerability_id, Finding.system_id).in_(sorted(missing)))
            .order_by(Finding.id)
            .with_for_update()
            .all()
        )
        for finding in rows:
            self.findings[(finding.vulnerability_id, finding.system_id)] = finding
        for pair in missing:
            self.findings.setdefault(pair, None)

    def sla_days(self, finding: Finding, system: System) -> int:
        if system.id not in self.product_ids:
            self.product_ids[system.id] = system_product_ids(system.id)
        return resolve_finding_sla_days(finding, self.policy, product_ids=self.product_ids[system.id])

    def audit(self, finding: Finding, action: str, values: dict) -> None:
        # Written after the chunk's flush, when the finding has its id.
        self.pending_audit.append((finding, action, values))

    def flush(self) -> None:
        db.session.flush()
        for finding, action, values in self.pending_audit:
            db.session.add(
                log_audit_event(
                    actor_id=self.actor_id,
                    action=action,
                    resource="findings",
                    record_id=finding.id,
                    team_id=finding.team_id,
                    new_values=values,
                )
            )
        self.pending_audit.clear()


def upsert_finding(
    vulnerability, system: System, normalized: NormalizedVuln, *, run: _IngestRun
) -> tuple[str, Finding | None]:
    """Create or refresh the finding; returns (created/updated/reopened, or
    resolved/skipped for a result the source reports as gone; the finding)."""
    key = (vulnerability.id, system.id)
    if key not in run.findings:
        run.prefetch([key])
    finding = run.findings[key]
    now, source = run.now, run.source
    if normalized.state == "resolved":
        if finding is None or finding.status not in OPEN_FINDING_STATUSES or finding.risk_accepted:
            return "skipped", finding
        removed = retire_evidence(finding, source, fixed=normalized)
        run.retired += removed
        if not removed or finding.evidence:
            return "skipped", finding
        _resolve(finding, run, "finding.resolved_at_source", {"source": source, "source_ref": normalized.source_ref})
        return "resolved", finding
    outcome = "updated"
    with db.session.no_autoflush:
        if finding is None:
            finding = Finding(
                vulnerability_id=vulnerability.id,
                system_id=system.id,
                team_id=system.team_id,
                status="Open",
                first_seen_at=now,
                last_seen_at=now,
                created_by=run.actor_id,
            )
            finding.vulnerability = vulnerability
            finding.system = system
            finding.sla_due_at = now + timedelta(days=run.sla_days(finding, system))
            db.session.add(finding)
            run.findings[key] = finding
            outcome = "created"
        else:
            finding.last_seen_at = now
            if finding.status == "Resolved":
                finding.status = "Open"
                finding.resolved_at = None
                # A regression gets a fresh clock rather than arriving already overdue.
                finding.sla_due_at = now + timedelta(days=run.sla_days(finding, system))
                outcome = "reopened"
        run.seen.add(record_evidence(finding, source, normalized, now))
        if normalized.details:
            finding.details = normalized.details[:20000]
        ref = normalized.source_ref or run.source_ref
        db.session.add(
            FindingObservation(
                finding=finding,
                source=source[:120],
                source_ref=ref and str(ref)[:255],
                raw_json=_raw(normalized),
                observed_at=now,
            )
        )
    if outcome != "updated":
        run.audit(
            finding,
            f"finding.{'create' if outcome == 'created' else 'reopened'}",
            {
                "vulnerability_id": vulnerability.id,
                "cve_id": vulnerability.cve_id,
                "system_id": system.id,
                "source": source,
            },
        )
    return outcome, finding


def _resolve(finding, run, action, values):
    finding.status = "Resolved"
    finding.resolved_at = run.now
    if finding.id is not None:  # Only existing findings have stable IDs in a preview.
        run.resolved_ids.append(finding.id)
    run.audit(finding, action, values)


def resolve_missing_findings(system_ids: set[int], run: _IngestRun) -> int:
    """A full scan withdraws only this source's omitted occurrences."""
    count = 0
    ids = sorted(system_ids)
    for offset in range(0, len(ids), _CHUNK):
        candidates = (
            Finding.query.options(selectinload(Finding.evidence))
            .filter(
                Finding.system_id.in_(ids[offset : offset + _CHUNK]),
                Finding.evidence.any(FindingEvidence.source == run.source),
                Finding.status.in_(OPEN_FINDING_STATUSES),
                Finding.risk_accepted.is_(False),
            )
            .order_by(Finding.id)
            .with_for_update()
            .all()
        )
        for finding in candidates:
            removed = retire_evidence(finding, run.source, seen=run.seen)
            run.retired += removed
            if removed and not finding.evidence:
                _resolve(
                    finding, run, "finding.auto_resolved", {"reason": f"not reported by the latest {run.source} scan"}
                )
                count += 1
        run.flush()
    return count


def ingest_results(
    items: Iterable[NormalizedVuln],
    *,
    covered_assets: Iterable[AssetRef] = (),
    source_label: str,
    source: str,
    team_id: int | None,
    product_version_id: int | None = None,
    target_system: System | None = None,
    resolve_missing: bool = False,
    actor_id: int | None = None,
) -> IngestResult:
    """Upsert vulnerabilities, then systems and findings. Does not commit.

    ``source`` is the finding's source family (e.g. ``scanner:nessus``), used to
    scope ``resolve_missing``; ``source_label`` (e.g. the filename) is kept on
    each observation. With ``target_system`` every result is recorded on that
    system; otherwise the asset in each result decides.
    """
    now = datetime.now(UTC)
    result = IngestResult()
    resolver = SystemResolver(team_id, result, actor_id=actor_id)
    run = _IngestRun(source=source, source_ref=source_label, now=now, actor_id=actor_id)
    vulns: dict[tuple, Vulnerability | None] = {}
    chunk: list[tuple[Vulnerability, System, NormalizedVuln]] = []

    def vulnerability_for(normalized: NormalizedVuln) -> Vulnerability | None:
        # One upsert per vulnerability per run: a CVE reported on 500 hosts
        # is the same catalog row 500 times.
        resolved = normalized.state == "resolved"
        vuln_team = None if normalized.cve_id else team_id
        key = (
            resolved,
            (normalized.cve_id or "").strip().upper(),
            None if normalized.cve_id else normalized.title,
            vuln_team,
        )
        if key in vulns:
            return vulns[key]
        if resolved:
            # Only ever closes what we already track; never creates records.
            vuln = _find_existing(normalized, team_id)
        else:
            # A CVE is shared knowledge (v4): its catalog row belongs to no team,
            # so every team with a finding on it can open it. A finding type
            # without a CVE ("GuardDuty: ...", a scanner check) stays with the
            # importing team, which is also how it is matched.
            vuln = _upsert_vulnerability_no_commit(normalized, source=source_label, team_id=vuln_team)
            db.session.flush()
            attach_finding(vuln, product_version_id=product_version_id)
        vulns[key] = vuln
        return vuln

    def process(batch) -> None:
        run.prefetch((vuln.id, system.id) for vuln, system, _ in batch)
        for vuln, system, normalized in batch:
            outcome, _ = upsert_finding(vuln, system, normalized, run=run)
            if outcome == "skipped":
                continue
            setattr(result, f"findings_{outcome}", getattr(result, f"findings_{outcome}") + 1)
        run.flush()

    for normalized in items:
        vuln = vulnerability_for(normalized)
        if vuln is None:
            continue
        if normalized.state != "resolved":
            result.vulnerabilities += 1
        if target_system is not None:
            system = target_system
            system.last_seen_at = now
            result.system_ids.add(system.id)
        else:
            system = resolver.resolve(normalized.asset, now, create=normalized.state != "resolved")
        if system is None:
            if normalized.state != "resolved":
                result.results_without_system += 1
            continue
        chunk.append((vuln, system, normalized))
        if len(chunk) >= _CHUNK:
            process(chunk)
            chunk = []
    if chunk:
        process(chunk)
    if resolve_missing:
        # Coverage is independent of positive rows. Do this only after the
        # parser has successfully consumed the entire file.
        if target_system is not None:
            target_system.last_seen_at = now
            result.system_ids.add(target_system.id)
        else:
            for asset in covered_assets:
                resolver.resolve(asset, now, create=False)
        result.findings_resolved += resolve_missing_findings(result.system_ids, run)
    result.evidence_retired = run.retired
    result.resolved_ids = run.resolved_ids
    if product_version_id:
        # Results linked to an app version reach every system running it (v4.9.0).
        from .deployment_findings import sync_for_product_versions

        synced = sync_for_product_versions([product_version_id], actor_id=actor_id)
        result.findings_created += synced.created
        result.findings_reopened += synced.reopened
        result.findings_resolved += synced.resolved
    return result
