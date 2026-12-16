"""Normalize inbound webhook payloads into vulnerability records.

Each source type (generic, GitHub/Dependabot, Trivy, etc.) has its own parser
that yields ``NormalizedVuln`` instances; the shared upsert path in
``vuln_ingest`` handles dedup and persistence.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from datetime import date
from typing import Any

from backend.database import db
from backend.services.vuln_ingest import AssetRef, NormalizedVuln


class WebhookPayloadError(ValueError):
    pass


_SEVERITY_ALIASES = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "moderate": "Medium",
    "low": "Low",
    "info": "None",
    "informational": "None",
    "none": "None",
    "unknown": "Medium",
}


def _normalize_severity(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    return _SEVERITY_ALIASES.get(raw.strip().lower())


def _parse_date(value: Any) -> date | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _generic_entries(payload: Mapping[str, Any]) -> list[dict[str, Any]]:
    vulns = payload.get("vulnerabilities")
    if isinstance(vulns, list):
        return [v for v in vulns if isinstance(v, Mapping)]
    if isinstance(payload.get("cve_id"), str) or isinstance(payload.get("title"), str):
        return [dict(payload)]
    raise WebhookPayloadError("payload must contain a 'vulnerabilities' array or a single vuln object")


_GENERIC_SYSTEM_TYPES = {"host", "vm", "container", "image", "cloud_resource", "service", "other"}


def _str(value: Any, limit: int = 500) -> str | None:
    return value.strip()[:limit] or None if isinstance(value, str) else None


def generic_asset(obj: Any) -> AssetRef | None:
    """``{"system": {"name", "type", "hostname", "fqdn", "ip", "image",
    "identifier", "cloud_provider", "cloud_account_id", "cloud_region",
    "cloud_resource_type", "arn"}}`` on the payload or an entry."""
    if not isinstance(obj, Mapping):
        return None
    system_type = (
        obj.get("type") if obj.get("type") in _GENERIC_SYSTEM_TYPES else ("image" if obj.get("image") else "host")
    )
    ips = obj.get("ip") or obj.get("ip_addresses") or ()
    if isinstance(ips, str):
        ips = (ips,)
    asset = AssetRef(
        system_type=system_type,
        name=_str(obj.get("name"), 255),
        hostname=_str(obj.get("hostname"), 255),
        fqdn=_str(obj.get("fqdn"), 255),
        ip_addresses=tuple(i for i in ips if isinstance(i, str))[:10],
        image_ref=_str(obj.get("image")),
        identifier=_str(obj.get("identifier")) or _str(obj.get("arn")),
        cloud_provider=_str(obj.get("cloud_provider"), 32),
        cloud_account_id=_str(obj.get("cloud_account_id"), 64),
        cloud_region=_str(obj.get("cloud_region"), 32),
        cloud_resource_type=_str(obj.get("cloud_resource_type"), 120),
        cloud_resource_id=_str(obj.get("arn"), 1024),
    )
    return asset if asset.display_name or asset.identifier else None


def _parse_generic(payload: Mapping[str, Any]) -> Iterable[NormalizedVuln]:
    shared_asset = generic_asset(payload.get("system") or payload.get("asset"))
    for entry in _generic_entries(payload):
        title = entry.get("title") or entry.get("summary") or entry.get("cve_id")
        if not isinstance(title, str) or not title.strip():
            continue
        cvss = entry.get("cvss_score")
        state = str(entry.get("state") or entry.get("status") or "").strip().lower()
        yield NormalizedVuln(
            asset=generic_asset(entry.get("system") or entry.get("asset")) or shared_asset,
            package_name=_str(entry.get("package_name") or entry.get("package"), 255),
            installed_version=_str(entry.get("installed_version"), 120),
            fixed_version=_str(entry.get("fixed_version"), 120),
            location=_str(entry.get("location")),
            details=_str(entry.get("details"), 20000),
            source_ref=_str(entry.get("id") or entry.get("source_id"), 255),
            state="resolved" if state in {"resolved", "fixed", "closed"} else "open",
            cve_id=entry.get("cve_id") if isinstance(entry.get("cve_id"), str) else None,
            title=title.strip(),
            description=entry.get("description") if isinstance(entry.get("description"), str) else None,
            severity=_normalize_severity(entry.get("severity")),
            cvss_score=float(cvss) if isinstance(cvss, (int, float)) else None,
            published_date=_parse_date(entry.get("published_date") or entry.get("published_at")),
            last_modified_date=_parse_date(entry.get("last_modified_date") or entry.get("modified_at")),
            raw_payload=entry,
        )


def _parse_github(payload: Mapping[str, Any]) -> Iterable[NormalizedVuln]:
    alert = payload.get("alert") if isinstance(payload.get("alert"), Mapping) else payload
    advisory = alert.get("security_advisory") if isinstance(alert.get("security_advisory"), Mapping) else {}
    vuln_meta = alert.get("security_vulnerability") if isinstance(alert.get("security_vulnerability"), Mapping) else {}

    cve_id = None
    for item in advisory.get("identifiers") or []:
        if isinstance(item, Mapping) and item.get("type") == "CVE":
            cve_id = item.get("value")
            break

    title = advisory.get("summary") or advisory.get("ghsa_id") or cve_id
    if not isinstance(title, str) or not title.strip():
        return

    severity = _normalize_severity(vuln_meta.get("severity") or advisory.get("severity"))
    cvss = advisory.get("cvss") if isinstance(advisory.get("cvss"), Mapping) else {}
    cvss_score = cvss.get("score") if isinstance(cvss.get("score"), (int, float)) else None

    yield NormalizedVuln(
        cve_id=cve_id if isinstance(cve_id, str) else None,
        title=title.strip(),
        description=advisory.get("description") if isinstance(advisory.get("description"), str) else None,
        severity=severity,
        cvss_score=float(cvss_score) if cvss_score is not None else None,
        published_date=_parse_date(advisory.get("published_at")),
        last_modified_date=_parse_date(advisory.get("updated_at")),
        raw_payload=payload,
    )


_ECR_URI = re.compile(
    r"^(?P<account>\d{12})\.dkr\.ecr\.(?P<region>[a-z0-9-]+)\.amazonaws\.com/(?P<repo>[^:@]+)(?::(?P<tag>[^@]+))?"
)


def trivy_asset(payload: Mapping[str, Any]) -> AssetRef | None:
    name = payload.get("ArtifactName")
    if not isinstance(name, str) or not name.strip():
        return None
    kind = payload.get("ArtifactType") or "container_image"
    metadata = payload.get("Metadata") if isinstance(payload.get("Metadata"), Mapping) else {}
    digests = [d for d in metadata.get("RepoDigests") or [] if isinstance(d, str)]
    digest = digests[0].split("@", 1)[1] if digests and "@" in digests[0] else None
    if kind == "container_image":
        ecr = _ECR_URI.match(name)
        if ecr:
            from backend.services.aws_findings import ecr_asset

            return ecr_asset(
                account=ecr["account"],
                repository=ecr["repo"],
                digest=digest,
                tags=[ecr["tag"]] if ecr["tag"] else [],
                region=ecr["region"],
            )
        return AssetRef(system_type="image", name=name, image_ref=digests[0] if digests else name, identifier=name)
    os_info = metadata.get("OS") if isinstance(metadata.get("OS"), Mapping) else {}
    os_name = " ".join(str(os_info.get(k)) for k in ("Family", "Name") if os_info.get(k)) or None
    if kind == "vm":
        return AssetRef(system_type="vm", name=name, identifier=name, operating_system=os_name)
    if kind in ("filesystem", "rootfs"):
        return AssetRef(system_type="host", name=name, hostname=name, operating_system=os_name)
    return AssetRef(system_type="other", name=name, identifier=name)


def _parse_trivy(payload: Mapping[str, Any]) -> Iterable[NormalizedVuln]:
    results = payload.get("Results") or payload.get("results")
    if not isinstance(results, list):
        raise WebhookPayloadError("Trivy payload must contain a 'Results' array")
    asset = trivy_asset(payload)
    for result in results:
        if not isinstance(result, Mapping):
            continue
        target = result.get("Target") if isinstance(result.get("Target"), str) else None
        for v in result.get("Vulnerabilities") or []:
            if not isinstance(v, Mapping):
                continue
            title = v.get("Title") or v.get("VulnerabilityID")
            if not isinstance(title, str) or not title.strip():
                continue
            cvss_obj = v.get("CVSS") if isinstance(v.get("CVSS"), Mapping) else {}
            cvss_score = None
            for vendor in cvss_obj.values():
                if isinstance(vendor, Mapping):
                    score = vendor.get("V3Score") or vendor.get("V2Score")
                    if isinstance(score, (int, float)):
                        cvss_score = float(score)
                        break
            yield NormalizedVuln(
                cve_id=v.get("VulnerabilityID") if isinstance(v.get("VulnerabilityID"), str) else None,
                title=title.strip(),
                description=v.get("Description") if isinstance(v.get("Description"), str) else None,
                severity=_normalize_severity(v.get("Severity")),
                cvss_score=cvss_score,
                published_date=_parse_date(v.get("PublishedDate")),
                last_modified_date=_parse_date(v.get("LastModifiedDate")),
                raw_payload=v,
                asset=asset,
                package_name=v.get("PkgName") if isinstance(v.get("PkgName"), str) else None,
                installed_version=v.get("InstalledVersion") if isinstance(v.get("InstalledVersion"), str) else None,
                fixed_version=v.get("FixedVersion") if isinstance(v.get("FixedVersion"), str) else None,
                location=target,
            )


PARSERS = {
    "generic": _parse_generic,
    "github": _parse_github,
    "dependabot": _parse_github,
    "trivy": _parse_trivy,
}


def _aws(kind: str):
    def parse(payload: Mapping[str, Any]) -> Iterable[NormalizedVuln]:
        from backend.services.aws_findings import AWS_PARSERS, AwsPayloadError

        try:
            yield from AWS_PARSERS[kind](payload)
        except AwsPayloadError as exc:
            raise WebhookPayloadError(str(exc)) from exc

    return parse


for _kind in ("aws_securityhub", "aws_guardduty", "aws_inspector", "aws_ecr"):
    PARSERS[_kind] = _aws(_kind)


def ingest_webhook_payload(
    *,
    source_type: str,
    payload: Mapping[str, Any],
    source_label: str,
    team_id: int | None = None,
    product_version_id: int | None = None,
    target_system=None,
):
    """Parse a payload by source_type into vulnerabilities, systems and
    findings. Returns an ``IngestResult``.

    ``team_id`` (the endpoint's team) owns new systems and findings, and is
    stamped on new CVE-less vulnerabilities. With ``target_system`` every
    result is recorded on that system.
    """
    from backend.services.finding_ingest import ingest_results

    parser = PARSERS.get(source_type)
    if parser is None:
        raise WebhookPayloadError(f"unsupported source_type: {source_type}")

    result = ingest_results(
        parser(payload),
        source_label=source_label,
        source=f"webhook:{source_type}",
        team_id=team_id,
        product_version_id=product_version_id,
        target_system=target_system,
    )
    db.session.commit()
    return result
