from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import date, datetime
from typing import Any

from backend.database import db
from backend.models import ProductVersion, Vulnerability, VulnerabilitySource, VulnerabilityVersion
from backend.services.component_correlation import correlate_vulnerability_to_components


@dataclass(frozen=True)
class AssetRef:
    """Where a scanner saw a result: a host, image, container... Imports use
    it to match or create the *system* a finding belongs to (v4)."""

    system_type: str = "host"
    name: str | None = None
    hostname: str | None = None
    fqdn: str | None = None
    ip_addresses: tuple[str, ...] = ()
    image_ref: str | None = None
    operating_system: str | None = None
    # Explicit matching key (e.g. an ARN, or repository:tag for an ECR image);
    # derived from hostname/FQDN/image/IP when absent.
    identifier: str | None = None
    cloud_provider: str | None = None
    cloud_account_id: str | None = None
    cloud_region: str | None = None
    cloud_resource_type: str | None = None
    cloud_resource_id: str | None = None

    @property
    def display_name(self) -> str | None:
        return (
            self.name
            or self.fqdn
            or self.hostname
            or self.image_ref
            or (self.ip_addresses[0] if self.ip_addresses else None)
        )


@dataclass(frozen=True)
class NormalizedVuln:
    cve_id: str | None
    title: str
    description: str | None = None
    severity: str | None = None
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    cwe_id: str | None = None
    references: tuple[str, ...] | None = None
    known_exploited: bool | None = None
    kev_date_added: date | None = None
    published_date: date | None = None
    last_modified_date: date | None = None
    raw_payload: Mapping[str, Any] | None = None
    # v4: per-instance details for the finding (all optional).
    asset: AssetRef | None = None
    package_name: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    location: str | None = None
    source_ref: str | None = None
    # Occurrence-specific text (e.g. a GuardDuty finding's title/description)
    # for the finding, where the vulnerability is a generic type/control.
    details: str | None = None
    # "resolved" when the source reports the issue gone (AWS RecordState
    # ARCHIVED, Workflow RESOLVED, Compliance PASSED).
    state: str = "open"


def attach_finding(vulnerability: Vulnerability, *, product_version_id: int | None = None) -> bool:
    """Link an imported scanner/webhook result's vulnerability to the product
    version it was found in (the import or webhook setting), as app-level
    tracking. The per-system finding, with its SLA, is made by the caller.
    Feed imports (NVD, KEV) do not call this, since a CVE in a feed is not
    in our estate until it is matched to something we run.
    Returns True if a new product link was made. Does not commit.
    """
    linked = False
    if product_version_id:
        exists = VulnerabilityVersion.query.filter_by(
            vulnerability_id=vulnerability.id,
            product_version_id=product_version_id,
        ).first()
        if exists is None:
            vulnerability.versions.append(
                VulnerabilityVersion(
                    product_version_id=product_version_id,
                    product_version=db.session.get(ProductVersion, product_version_id),
                )
            )
            linked = True
    return linked


def upsert_vulnerability(
    normalized: NormalizedVuln,
    *,
    source: str | None = None,
    source_id: str | None = None,
    team_id: int | None = None,
) -> Vulnerability:
    """Upsert a normalized vuln.

    F15: ``team_id`` is applied ONLY when the vuln row is first created. Once a
    vuln exists in the DB its ``team_id`` is immutable through ingest paths —
    shared-pool vulns (NULL) stay shared even if a later product linkage would
    otherwise suggest promotion. See docs/plans/done/F15-team-acl.md §6.
    """
    vulnerability = _upsert_vulnerability_no_commit(
        normalized,
        source=source,
        source_id=source_id,
        team_id=team_id,
    )

    db.session.commit()
    return vulnerability


def _upsert_vulnerability_no_commit(
    normalized: NormalizedVuln,
    *,
    source: str | None = None,
    source_id: str | None = None,
    team_id: int | None = None,
) -> Vulnerability:
    # Imported here: backend.api's package import loads the plugins, which
    # import this module (a cycle when this module is imported first).
    from backend.api.validation import normalize_cve_id

    normalized = replace(
        normalized,
        cve_id=normalize_cve_id(normalized.cve_id, required=False),
    )

    if normalized.cve_id:
        team_id = None  # a CVE is shared catalog knowledge, whoever imports it
    vulnerability = _find_existing(normalized, team_id)

    if vulnerability is None:
        vulnerability = Vulnerability(
            cve_id=normalized.cve_id,
            title=normalized.title,
            team_id=team_id,
        )
        db.session.add(vulnerability)
    elif normalized.cve_id and vulnerability.team_id is not None:
        # A CVE row stamped with one team (manual create before v4.7.0) would
        # hide from every other team that has findings on it.
        vulnerability.team_id = None

    _apply_normalized(vulnerability, normalized)

    if source:
        _upsert_source(vulnerability, source, source_id, normalized.raw_payload)

    if source and normalized.cve_id:
        correlate_vulnerability_to_components(
            vulnerability,
            source=source,
            cve_id=normalized.cve_id,
            raw_payload=normalized.raw_payload,
        )
    return vulnerability


def upsert_vulnerabilities(
    normalized_items: list[NormalizedVuln],
    *,
    source: str | None = None,
    team_id: int | None = None,
) -> list[Vulnerability]:
    results: list[Vulnerability] = []
    try:
        for normalized in normalized_items:
            results.append(
                _upsert_vulnerability_no_commit(
                    normalized,
                    source=source,
                    source_id=_extract_source_id(normalized),
                    team_id=team_id,
                )
            )

        db.session.commit()
    except Exception:
        db.session.rollback()
        raise

    return results


def _find_existing(normalized: NormalizedVuln, team_id: int | None = None) -> Vulnerability | None:
    """Find the record an incoming finding should update.

    A finding with a CVE matches only on that CVE. It used to fall back to a
    title match, so a new CVE whose title happened to equal an existing
    record's was merged into it — and _apply_normalized then overwrote that
    record's cve_id.

    A finding without a CVE may match by exact title, but only a record that
    also has no CVE and belongs to the same team: titles like "SSL certificate
    expired" are not identities, and one team's import must not rewrite
    another team's record.
    """
    if normalized.cve_id:
        return Vulnerability.query.filter_by(cve_id=normalized.cve_id).first()
    if not normalized.title:
        return None
    query = Vulnerability.query.filter(
        Vulnerability.title == normalized.title,
        Vulnerability.cve_id.is_(None),
    )
    query = query.filter(Vulnerability.team_id == team_id if team_id is not None else Vulnerability.team_id.is_(None))
    return query.first()


def _apply_normalized(vulnerability: Vulnerability, normalized: NormalizedVuln) -> None:
    vulnerability.title = normalized.title or vulnerability.title
    if normalized.cve_id:
        vulnerability.cve_id = normalized.cve_id
    if normalized.description is not None:
        vulnerability.description = normalized.description
    if normalized.severity is not None and normalized.severity != vulnerability.severity:
        had_severity = vulnerability.id is not None
        vulnerability.severity = normalized.severity
        if had_severity:
            # Open findings take their SLA from it (a feed can re-score a CVE).
            from .findings import recompute_open_finding_slas

            recompute_open_finding_slas(vulnerability.id)
    if normalized.cvss_score is not None:
        vulnerability.cvss_score = normalized.cvss_score
    if normalized.cvss_vector is not None:
        vulnerability.cvss_vector = normalized.cvss_vector
    if normalized.cvss_version is not None:
        vulnerability.cvss_version = normalized.cvss_version
    if normalized.cwe_id is not None:
        vulnerability.cwe_id = normalized.cwe_id
    if normalized.references:
        existing = list(vulnerability.references_json or [])
        seen = set(existing)
        for reference in normalized.references:
            if reference not in seen:
                existing.append(reference)
                seen.add(reference)
        vulnerability.references_json = existing
    if normalized.known_exploited is not None:
        vulnerability.known_exploited = normalized.known_exploited
    if normalized.kev_date_added is not None:
        vulnerability.kev_date_added = normalized.kev_date_added
    if normalized.published_date is not None:
        vulnerability.published_date = normalized.published_date
    if normalized.last_modified_date is not None:
        vulnerability.last_modified_date = normalized.last_modified_date


def _upsert_source(
    vulnerability: Vulnerability,
    source: str,
    source_id: str | None,
    raw_payload: Mapping[str, Any] | None,
) -> None:
    query = VulnerabilitySource.query.filter_by(
        vulnerability_id=vulnerability.id,
        source=source,
        source_id=source_id,
    )
    existing = query.first()
    if existing is None:
        existing = VulnerabilitySource(
            vulnerability=vulnerability,
            source=source,
            source_id=source_id,
        )
        db.session.add(existing)

    if raw_payload is not None:
        existing.raw_json = dict(raw_payload)


def _extract_source_id(normalized: NormalizedVuln) -> str | None:
    if normalized.cve_id:
        return normalized.cve_id
    if normalized.raw_payload:
        for key in ("id", "source_id", "sourceId"):
            value = normalized.raw_payload.get(key)
            if isinstance(value, str) and value:
                return value
    return None


def parse_date(value: Any) -> date | None:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        normalized = value.replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(normalized).date()
        except ValueError:
            return None
    return None
