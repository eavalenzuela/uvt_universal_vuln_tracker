"""Bulk scanner import adapters (F19, v4).

Accepts scanner output files (Nessus .nessus XML, Qualys CSV, Trivy JSON, and
AWS Security Hub / GuardDuty / Inspector / ECR scan JSON) and normalizes each
result into a NormalizedVuln with the asset it was seen on. ``finding_ingest``
turns those into vulnerabilities, systems and findings. Trivy JSON reuses the
parser from ``webhook_ingest`` to avoid divergence.
"""

from __future__ import annotations

import csv
import io
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from datetime import date
from typing import Any

from backend.services.aws_findings import AWS_PARSERS, AwsPayloadError, parse_aws_bytes
from backend.services.finding_ingest import IngestResult, ingest_results
from backend.services.vuln_ingest import AssetRef, NormalizedVuln
from backend.services.webhook_ingest import WebhookPayloadError, _parse_trivy, trivy_asset


class ScannerImportError(ValueError):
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
    # Nessus risk_factor numeric string form (0..4)
    "4": "Critical",
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "None",
}


def _normalize_severity(raw: Any) -> str | None:
    if raw is None:
        return None
    text = str(raw).strip().lower()
    return _SEVERITY_ALIASES.get(text)


def _parse_date(value: Any) -> date | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def _float_or_none(value: Any) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Nessus (.nessus XML)
# ---------------------------------------------------------------------------


def _nessus_host_asset(host) -> AssetRef:
    props = {tag.attrib.get("name"): (tag.text or "").strip() for tag in host.findall("HostProperties/tag")}
    name = (host.attrib.get("name") or "").strip()
    ip = props.get("host-ip") or (name if _looks_like_ip(name) else None)
    fqdn = props.get("host-fqdn") or None
    hostname = (
        props.get("hostname") or props.get("netbios-name") or (name if name and not _looks_like_ip(name) else None)
    )
    return AssetRef(
        system_type="host",
        name=fqdn or hostname or name or ip,
        hostname=hostname,
        fqdn=fqdn,
        ip_addresses=(ip,) if ip else (),
        operating_system=props.get("operating-system") or None,
    )


def _looks_like_ip(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _nessus_items(report_item, asset: AssetRef | None) -> Iterable[NormalizedVuln]:
    plugin_name = report_item.attrib.get("pluginName") or report_item.findtext("plugin_name")
    if not plugin_name:
        return
    cves = [c.text.strip() for c in report_item.findall("cve") if c.text and c.text.strip()]
    severity = _normalize_severity(report_item.attrib.get("severity") or report_item.findtext("risk_factor"))
    if not cves and severity == "None":
        return  # informational plugin output (OS detection, open ports...): not a finding
    cvss_score = _float_or_none(report_item.findtext("cvss3_base_score") or report_item.findtext("cvss_base_score"))
    description = report_item.findtext("description") or report_item.findtext("synopsis")
    port = report_item.attrib.get("port")
    protocol = report_item.attrib.get("protocol")
    location = f"{protocol}/{port}" if port and port != "0" else None
    plugin_id = report_item.attrib.get("pluginID")
    for cve_id in cves or [None]:
        yield NormalizedVuln(
            cve_id=cve_id,
            title=plugin_name.strip(),
            description=description.strip() if isinstance(description, str) else None,
            severity=severity,
            cvss_score=cvss_score,
            published_date=_parse_date(report_item.findtext("plugin_publication_date")),
            last_modified_date=_parse_date(report_item.findtext("plugin_modification_date")),
            raw_payload={
                "plugin_id": plugin_id,
                "plugin_family": report_item.attrib.get("pluginFamily"),
                "port": port,
            },
            asset=asset,
            location=location,
            source_ref=f"nessus-plugin:{plugin_id}" if plugin_id else None,
            details=(report_item.findtext("plugin_output") or "").strip()[:4000] or None,
        )


def parse_nessus(xml_bytes: bytes, *, coverage=None) -> Iterable[NormalizedVuln]:
    """Parse a Tenable Nessus .nessus v2 report.

    Each <ReportHost> is a system; each <ReportItem> one result on it, expanded
    to one finding per CVE it lists. Informational items without a CVE are
    skipped.
    """
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        raise ScannerImportError(f"invalid Nessus XML: {exc}") from exc

    if coverage is not None and root.tag != "NessusClientData_v2":
        raise ScannerImportError("A full rescan requires a Nessus v2 report")
    hosts = list(root.iter("ReportHost"))
    if not hosts:
        if coverage is not None and root.find("Report") is None:
            raise ScannerImportError("Missing Nessus report")
        for report_item in root.iter("ReportItem"):
            yield from _nessus_items(report_item, None)
        return
    for host in hosts:
        asset = _nessus_host_asset(host)
        if coverage is not None:
            coverage.append(asset)
        for report_item in host.findall("ReportItem"):
            if coverage is not None and not (report_item.get("pluginName") or report_item.findtext("plugin_name")):
                raise ScannerImportError("Incomplete Nessus report item")
            yield from _nessus_items(report_item, asset)


# ---------------------------------------------------------------------------
# Qualys CSV
# ---------------------------------------------------------------------------

_QUALYS_ALIASES = {
    "title": ("Title", "VULN TITLE", "QID Title"),
    "qid": ("QID",),
    "cve": ("CVE ID", "CVE"),
    "severity": ("Severity", "Vuln Severity"),
    "cvss": ("CVSS Base", "CVSS3 Base", "CVSS"),
    "description": ("Description", "Threat"),
    "first_seen": ("First Detected", "First Found"),
    "last_seen": ("Last Detected", "Last Found", "Last Updated"),
    "ip": ("IP", "IP Address"),
    "dns": ("DNS", "DNS Name", "FQDN"),
    "netbios": ("NetBIOS", "NetBIOS Name"),
    "os": ("OS", "Operating System"),
    "port": ("Port",),
    "protocol": ("Protocol",),
    "status": ("Vuln Status", "Status"),
    "results": ("Results",),
}


def _pick(row: dict[str, str], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        if key in row and row[key]:
            return row[key]
    return None


def parse_qualys_csv(csv_bytes: bytes, *, coverage=None) -> Iterable[NormalizedVuln]:
    """Parse a Qualys VM detection CSV export.

    Column layout varies by export profile; we probe a handful of known header
    names. Rows without a usable title or QID are skipped.
    """
    try:
        text = csv_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ScannerImportError(f"invalid Qualys CSV encoding: {exc}") from exc

    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise ScannerImportError("Qualys CSV has no header row")

    if coverage is not None and not set(reader.fieldnames).intersection(
        _QUALYS_ALIASES["title"] + _QUALYS_ALIASES["qid"]
    ):
        raise ScannerImportError("A full Qualys rescan requires a title or QID column")
    for row in reader:
        title = _pick(row, _QUALYS_ALIASES["title"])
        qid = _pick(row, _QUALYS_ALIASES["qid"])
        if not title:
            title = f"QID {qid}" if qid else None
        if coverage is not None and (not title or None in row or None in row.values()):
            raise ScannerImportError("Incomplete Qualys row")
        if not title:
            continue

        cve_raw = _pick(row, _QUALYS_ALIASES["cve"])
        # Qualys lists several CVEs comma-separated: one finding each.
        cves = [c.strip() for c in (cve_raw or "").split(",") if c.strip()]

        ip = _pick(row, _QUALYS_ALIASES["ip"])
        dns = _pick(row, _QUALYS_ALIASES["dns"])
        netbios = _pick(row, _QUALYS_ALIASES["netbios"])
        asset = None
        if ip or dns or netbios:
            asset = AssetRef(
                system_type="host",
                name=dns or netbios or ip,
                hostname=netbios or None,
                fqdn=dns or None,
                ip_addresses=(ip.strip(),) if ip else (),
                operating_system=_pick(row, _QUALYS_ALIASES["os"]),
            )
        port = _pick(row, _QUALYS_ALIASES["port"])
        protocol = _pick(row, _QUALYS_ALIASES["protocol"])
        if coverage is not None and asset:
            coverage.append(asset)
        status = (_pick(row, _QUALYS_ALIASES["status"]) or "").strip().lower()

        for cve_id in cves or [None]:
            yield NormalizedVuln(
                cve_id=cve_id,
                title=title.strip(),
                description=_pick(row, _QUALYS_ALIASES["description"]),
                severity=_normalize_severity(_pick(row, _QUALYS_ALIASES["severity"])),
                cvss_score=_float_or_none(_pick(row, _QUALYS_ALIASES["cvss"])),
                published_date=_parse_date(_pick(row, _QUALYS_ALIASES["first_seen"])),
                last_modified_date=_parse_date(_pick(row, _QUALYS_ALIASES["last_seen"])),
                raw_payload={"qid": qid, "qualys_row": row},
                asset=asset,
                location=f"{protocol}/{port}".strip("/") if port else None,
                source_ref=f"qualys-qid:{qid}" if qid else None,
                details=(_pick(row, _QUALYS_ALIASES["results"]) or "")[:4000] or None,
                state="resolved" if status == "fixed" else "open",
            )


# ---------------------------------------------------------------------------
# Trivy JSON (reuses webhook parser so behavior stays identical)
# ---------------------------------------------------------------------------


def parse_trivy_json(json_bytes: bytes, *, coverage=None) -> Iterable[NormalizedVuln]:
    import json

    try:
        payload = json.loads(json_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ScannerImportError(f"invalid Trivy JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ScannerImportError("Trivy JSON must be a JSON object")
    if coverage is not None:
        results = payload.get("Results", payload.get("results"))
        if not isinstance(results, list):
            raise ScannerImportError("A full Trivy rescan requires a Results array")
        for entry in results:
            if not isinstance(entry, dict):
                raise ScannerImportError("Invalid Trivy result")
            vulns = entry.get("Vulnerabilities", [])
            if not isinstance(vulns, list) or any(
                not isinstance(v, dict)
                or not isinstance(v.get("Title") or v.get("VulnerabilityID"), str)
                or not (v.get("Title") or v.get("VulnerabilityID")).strip()
                for v in vulns
            ):
                raise ScannerImportError("Incomplete Trivy vulnerability list")
        if asset := trivy_asset(payload):
            coverage.append(asset)
    try:
        yield from _parse_trivy(payload)
    except WebhookPayloadError as exc:
        raise ScannerImportError(str(exc)) from exc


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

PARSERS = {
    "nessus": parse_nessus,
    "qualys": parse_qualys_csv,
    "trivy": parse_trivy_json,
}


def _aws_parser(kind: str):
    def parse(file_bytes: bytes, *, coverage=None) -> Iterable[NormalizedVuln]:
        try:
            yield from parse_aws_bytes(kind, file_bytes, coverage=coverage)
        except AwsPayloadError as exc:
            raise ScannerImportError(str(exc)) from exc

    return parse


for _kind in AWS_PARSERS:
    PARSERS[_kind] = _aws_parser(_kind)


def import_scanner_file(
    *,
    scanner: str,
    file_bytes: bytes,
    source_label: str,
    team_id: int | None = None,
    product_version_id: int | None = None,
    target_system=None,
    resolve_missing: bool = False,
    actor_id: int | None = None,
) -> IngestResult:
    """Import scanner results. The caller commits the import and audit row together."""
    parser = PARSERS.get(scanner)
    if parser is None:
        raise ScannerImportError(f"unsupported scanner: {scanner}")

    # Parsers populate coverage as they stream. Empty reports can identify
    # an existing host or image independently of the findings they contain.
    coverage = []
    kwargs = {"coverage": coverage} if resolve_missing else {}
    return ingest_results(
        parser(file_bytes, **kwargs),
        covered_assets=coverage,
        source_label=source_label,
        source=f"scanner:{scanner}",
        team_id=team_id,
        product_version_id=product_version_id,
        target_system=target_system,
        resolve_missing=resolve_missing,
        actor_id=actor_id,
    )
