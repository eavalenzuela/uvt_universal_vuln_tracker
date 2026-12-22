"""AWS security findings as UVT findings (v4: AWS is first-class).

Parsers for what AWS tooling emits, each yielding ``NormalizedVuln`` with an
``AssetRef`` that identifies the AWS resource as a system:

* Security Hub (ASFF): ``aws securityhub get-findings`` output, an EventBridge
  "Security Hub Findings - Imported" event, a list, or a single finding. Covers
  everything Security Hub aggregates: Inspector CVEs, GuardDuty threats, CSPM
  control failures.
* GuardDuty: ``aws guardduty get-findings`` output (PascalCase), an EventBridge
  "GuardDuty Finding" event (camelCase), a list, or a single finding.
* Inspector v2: ``aws inspector2 list-findings`` output, an EventBridge
  "Inspector2 Finding" event, or a single finding. ECR *enhanced* scanning
  findings are Inspector findings.
* ECR basic scanning: ``aws ecr describe-image-scan-findings`` output (its
  ``enhancedFindings``, if present, go through the Inspector parser).

Identity rules, so the same resource from different sources is one system:

* ARN, lowercased, for everything that has one (EC2 instances are given their
  ARN even where a source only names ``i-...``; Lambda ARNs lose the
  version/alias qualifier).
* ECR images: ``ecr:<account>/<repository>@<digest>`` (an image *is* its
  digest; tags are labels and are kept on the system). Region is not part of
  the key because basic scan output does not carry it.
* ECS tasks are ephemeral: GuardDuty task details that name a service
  (``group: service:<name>``) are recorded on the ECS *service*.

Findings without a CVE (GuardDuty threat types, Security Hub controls,
Inspector network reachability) become advisories keyed by type/control, so
repeated detections on one resource are one finding; the occurrence-specific
title/description goes on the finding's details.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from datetime import date
from typing import Any

from .vuln_ingest import AssetRef, NormalizedVuln


class AwsPayloadError(ValueError):
    pass


_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_LABEL_SEVERITY = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "INFORMATIONAL": "None",
    "UNTRIAGED": "Medium",
}


def _g(obj: Any, key: str, default=None):
    """Read ``key`` from PascalCase (CLI) or camelCase (EventBridge) JSON."""
    if not isinstance(obj, Mapping):
        return default
    if key in obj:
        return obj[key]
    camel = key[:1].lower() + key[1:]
    return obj.get(camel, default)


def _date(value: Any) -> date | None:
    if isinstance(value, str) and len(value) >= 10:
        try:
            return date.fromisoformat(value[:10])
        except ValueError:
            return None
    return None


def _float(value: Any) -> float | None:
    try:
        return float(value) if value is not None and value != "" else None
    except (TypeError, ValueError):
        return None


def _cve_or_none(value: Any) -> str | None:
    return value.upper() if isinstance(value, str) and _CVE_RE.match(value) else None


def _arn_tail(arn: str) -> str:
    return re.split(r"[:/]", arn)[-1] if arn else arn


def _ec2_arn(instance_id: str, region: str | None, account: str | None) -> str:
    if instance_id.startswith("arn:"):
        return instance_id
    return f"arn:aws:ec2:{region or ''}:{account or ''}:instance/{instance_id}"


def _lambda_arn(arn: str) -> str:
    # arn:aws:lambda:region:acct:function:name[:qualifier]
    parts = arn.split(":")
    return ":".join(parts[:7]) if len(parts) > 7 else arn


def ecr_asset(
    *,
    account: str | None,
    repository: str,
    digest: str | None,
    tags=(),
    region: str | None = None,
    arn: str | None = None,
) -> AssetRef:
    tags = [t for t in (tags or []) if t]
    uri = f"{account}.dkr.ecr.{region}.amazonaws.com/{repository}" if account and region else repository
    ident = (
        f"ecr:{account or 'unknown'}/{repository}@{digest}"
        if digest
        else f"ecr:{account or 'unknown'}/{repository}:{tags[0] if tags else 'latest'}"
    )
    short = digest.split(":")[-1][:12] if digest else None
    label = f"{repository}:{tags[0]}" if tags else repository
    return AssetRef(
        system_type="image",
        name=f"{label} ({short})" if short else label,
        image_ref=f"{uri}@{digest}" if digest else f"{uri}:{tags[0] if tags else 'latest'}",
        identifier=ident,
        cloud_provider="aws",
        cloud_account_id=account,
        cloud_region=region,
        cloud_resource_type="AwsEcrContainerImage",
        cloud_resource_id=arn,
    )


def _envelope(payload: Any, *, list_keys: tuple[str, ...], single_marker) -> list[Mapping]:
    """Unwrap CLI output, EventBridge events, lists and single objects."""
    if isinstance(payload, list):
        return [p for p in payload if isinstance(p, Mapping)]
    if not isinstance(payload, Mapping):
        raise AwsPayloadError("payload must be a JSON object or array")
    detail = payload.get("detail")
    if isinstance(detail, Mapping):
        return _envelope(detail, list_keys=list_keys, single_marker=single_marker)
    for key in list_keys:
        if isinstance(payload.get(key), list):
            return [p for p in payload[key] if isinstance(p, Mapping)]
    if single_marker(payload):
        return [payload]
    raise AwsPayloadError(
        f"no findings found (expected one of {', '.join(list_keys)}, an EventBridge event, or a finding)"
    )


# ---------------------------------------------------------------------------
# Security Hub (ASFF)
# ---------------------------------------------------------------------------

_ASFF_SYSTEM_TYPES = {
    "AwsEc2Instance": "vm",
    "AwsEcrContainerImage": "image",
    "AwsEcsService": "service",
    "AwsEcsTask": "container",
    "AwsEcsContainer": "container",
    "Container": "container",
    "AwsLambdaFunction": "service",
}


def asff_asset(resource: Mapping, *, account: str | None, region: str | None) -> AssetRef | None:
    rtype = resource.get("Type") or "Other"
    rid = resource.get("Id")
    if not isinstance(rid, str) or not rid:
        return None
    region = resource.get("Region") or region
    details = resource.get("Details") if isinstance(resource.get("Details"), Mapping) else {}
    if rtype == "AwsEcrContainerImage":
        d = details.get("AwsEcrContainerImage") or {}
        repo = d.get("RepositoryName") or _arn_tail(rid)
        return ecr_asset(
            account=d.get("RegistryId") or account,
            repository=repo,
            digest=d.get("ImageDigest"),
            tags=d.get("ImageTags") or [],
            region=region,
            arn=rid,
        )
    ident = rid
    name = _arn_tail(rid)
    hostname = None
    ips: tuple[str, ...] = ()
    if rtype == "AwsEc2Instance":
        d = details.get("AwsEc2Instance") or {}
        ident = _ec2_arn(rid, region, account)
        name = _arn_tail(ident)
        ips = tuple((d.get("IpV4Addresses") or [])[:10])
        hostname = None
    elif rtype == "AwsLambdaFunction":
        ident = _lambda_arn(rid)
        name = _arn_tail(ident)
    return AssetRef(
        system_type=_ASFF_SYSTEM_TYPES.get(rtype, "cloud_resource"),
        name=name,
        hostname=hostname,
        ip_addresses=ips,
        identifier=ident,
        cloud_provider="aws",
        cloud_account_id=account,
        cloud_region=region,
        cloud_resource_type=rtype,
        cloud_resource_id=rid if rid.startswith("arn:") else ident,
    )


def _asff_state(finding: Mapping) -> str | None:
    workflow = (finding.get("Workflow") or {}).get("Status") or finding.get("WorkflowState")
    if workflow == "SUPPRESSED":
        return None  # someone decided in Security Hub; do not create or change
    compliance = (finding.get("Compliance") or {}).get("Status")
    if finding.get("RecordState") == "ARCHIVED" or workflow == "RESOLVED" or compliance == "PASSED":
        return "resolved"
    return "open"


def parse_securityhub(payload: Any) -> Iterable[NormalizedVuln]:
    findings = _envelope(
        payload, list_keys=("Findings", "findings"), single_marker=lambda p: "SchemaVersion" in p and "Resources" in p
    )
    for f in findings:
        state = _asff_state(f)
        if state is None:
            continue
        account, region = f.get("AwsAccountId"), f.get("Region")
        severity = _LABEL_SEVERITY.get(str((f.get("Severity") or {}).get("Label") or "").upper())
        title = (f.get("Title") or "").strip()
        description = f.get("Description")
        product = (
            f.get("ProductName") or (f.get("ProductFields") or {}).get("aws/securityhub/ProductName") or "Security Hub"
        )
        assets = [
            a
            for a in (
                asff_asset(r, account=account, region=region)
                for r in f.get("Resources") or []
                if isinstance(r, Mapping)
            )
            if a
        ]
        if not assets:
            continue
        finding_id = f.get("Id")
        vulns = [v for v in f.get("Vulnerabilities") or [] if isinstance(v, Mapping)]
        for asset in assets:
            if vulns:
                for v in vulns:
                    vid = v.get("Id")
                    if not isinstance(vid, str) or not vid:
                        continue
                    cve = _cve_or_none(vid)
                    pkgs = [p for p in v.get("VulnerablePackages") or [] if isinstance(p, Mapping)] or [{}]
                    cvss = next((c for c in v.get("Cvss") or [] if isinstance(c, Mapping)), {})
                    for pkg in pkgs:
                        yield NormalizedVuln(
                            cve_id=cve,
                            title=(title if cve else vid) or vid,
                            description=description,
                            severity=severity,
                            cvss_score=_float(cvss.get("BaseScore")),
                            cvss_vector=cvss.get("BaseVector"),
                            cvss_version=cvss.get("Version"),
                            references=tuple(v.get("ReferenceUrls") or ()) or None,
                            published_date=_date(v.get("VendorCreatedAt")),
                            raw_payload={
                                "product": product,
                                "finding_id": finding_id,
                                "generator": f.get("GeneratorId"),
                            },
                            asset=asset,
                            package_name=pkg.get("Name"),
                            installed_version=pkg.get("Version"),
                            fixed_version=pkg.get("FixedInVersion"),
                            location=pkg.get("FilePath"),
                            source_ref=finding_id,
                            state=state,
                        )
                continue
            if severity == "None" and state == "open":
                continue  # informational, no CVE: noise
            control = (f.get("Compliance") or {}).get("SecurityControlId")
            types = [t for t in f.get("Types") or [] if isinstance(t, str)]
            if control:
                key = f"{control}: {title}" if title else control
            elif "guardduty" in str(product).lower() and types:
                key = f"GuardDuty: {types[0].split('/')[-1]}"
            else:
                key = title or str(f.get("GeneratorId") or "Security Hub finding")
            yield NormalizedVuln(
                cve_id=None,
                title=key[:255],
                severity=severity,
                raw_payload={"product": product, "finding_id": finding_id, "types": types},
                asset=asset,
                details=f"{title}\n\n{description or ''}".strip() or None,
                source_ref=finding_id,
                state=state,
            )


# ---------------------------------------------------------------------------
# GuardDuty
# ---------------------------------------------------------------------------


def _guardduty_severity(value: Any) -> str:
    score = _float(value) or 0.0
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    return "Low"


def guardduty_asset(resource: Mapping, *, account: str | None, region: str | None) -> AssetRef | None:
    rtype = _g(resource, "ResourceType") or "Other"
    base = dict(cloud_provider="aws", cloud_account_id=account, cloud_region=region)
    instance = _g(resource, "InstanceDetails")
    if rtype == "Instance" and isinstance(instance, Mapping) and _g(instance, "InstanceId"):
        iid = _g(instance, "InstanceId")
        ips = []
        for nic in _g(instance, "NetworkInterfaces") or []:
            for key in ("PrivateIpAddress", "PublicIp"):
                if _g(nic, key):
                    ips.append(_g(nic, key))
        arn = _ec2_arn(iid, region, account)
        return AssetRef(
            system_type="vm",
            name=iid,
            hostname=_g(instance, "PrivateDnsName") or None,
            ip_addresses=tuple(ips[:10]),
            identifier=arn,
            cloud_resource_type="AwsEc2Instance",
            cloud_resource_id=arn,
            **base,
        )
    ecs = _g(resource, "EcsClusterDetails")
    if rtype == "ECSCluster" and isinstance(ecs, Mapping):
        cluster_arn = _g(ecs, "Arn")
        cluster_name = _g(ecs, "Name") or (_arn_tail(cluster_arn) if cluster_arn else None)
        task = _g(ecs, "TaskDetails") or {}
        group = _g(task, "Group") or ""
        if isinstance(group, str) and group.startswith("service:") and cluster_name:
            service = group.split(":", 1)[1]
            arn = f"arn:aws:ecs:{region}:{account}:service/{cluster_name}/{service}"
            return AssetRef(
                system_type="service",
                name=f"{cluster_name}/{service}",
                identifier=arn,
                cloud_resource_type="AwsEcsService",
                cloud_resource_id=arn,
                **base,
            )
        if cluster_arn:
            return AssetRef(
                system_type="cloud_resource",
                name=cluster_name,
                identifier=cluster_arn,
                cloud_resource_type="AwsEcsCluster",
                cloud_resource_id=cluster_arn,
                **base,
            )
    eks = _g(resource, "EksClusterDetails")
    if rtype == "EKSCluster" and isinstance(eks, Mapping) and _g(eks, "Arn"):
        arn = _g(eks, "Arn")
        return AssetRef(
            system_type="cloud_resource",
            name=_g(eks, "Name") or _arn_tail(arn),
            identifier=arn,
            cloud_resource_type="AwsEksCluster",
            cloud_resource_id=arn,
            **base,
        )
    buckets = _g(resource, "S3BucketDetails")
    if rtype == "S3Bucket" and isinstance(buckets, list) and buckets and _g(buckets[0], "Arn"):
        arn = _g(buckets[0], "Arn")
        return AssetRef(
            system_type="cloud_resource",
            name=_g(buckets[0], "Name") or _arn_tail(arn),
            identifier=arn,
            cloud_resource_type="AwsS3Bucket",
            cloud_resource_id=arn,
            **base,
        )
    lam = _g(resource, "LambdaDetails")
    if rtype == "Lambda" and isinstance(lam, Mapping) and _g(lam, "FunctionArn"):
        arn = _lambda_arn(_g(lam, "FunctionArn"))
        return AssetRef(
            system_type="service",
            name=_g(lam, "FunctionName") or _arn_tail(arn),
            identifier=arn,
            cloud_resource_type="AwsLambdaFunction",
            cloud_resource_id=arn,
            **base,
        )
    rds = _g(resource, "RdsDbInstanceDetails")
    if isinstance(rds, Mapping) and _g(rds, "DbInstanceArn"):
        arn = _g(rds, "DbInstanceArn")
        return AssetRef(
            system_type="cloud_resource",
            name=_g(rds, "DbInstanceIdentifier") or _arn_tail(arn),
            identifier=arn,
            cloud_resource_type="AwsRdsDbInstance",
            cloud_resource_id=arn,
            **base,
        )
    key = _g(resource, "AccessKeyDetails")
    if rtype == "AccessKey" and isinstance(key, Mapping):
        user = _g(key, "UserName")
        principal = f"arn:aws:iam::{account}:user/{user}" if user and _g(key, "UserType") in (None, "IAMUser") else None
        ident = principal or f"aws-access-key:{account}:{_g(key, 'AccessKeyId')}"
        return AssetRef(
            system_type="cloud_resource",
            name=user or _g(key, "AccessKeyId"),
            identifier=ident,
            cloud_resource_type="AwsIamAccessKey",
            cloud_resource_id=principal,
            **base,
        )
    # Unknown resource type: one system per account/region/type.
    return AssetRef(
        system_type="cloud_resource",
        name=f"{rtype} in {account}/{region}",
        identifier=f"aws:{account}:{region}:{rtype}",
        cloud_resource_type=str(rtype),
        **base,
    )


def _guardduty_location(resource: Mapping) -> str | None:
    """Where on the system: the ECS task, or the access key, when known."""
    task = _g(_g(resource, "EcsClusterDetails") or {}, "TaskDetails") or {}
    if _g(task, "Arn"):
        return "task " + str(_g(task, "Arn")).split("/")[-1][:120]
    key = _g(resource, "AccessKeyDetails") or {}
    if _g(key, "AccessKeyId"):
        return f"access key {_g(key, 'AccessKeyId')}"
    return None


def parse_guardduty(payload: Any) -> Iterable[NormalizedVuln]:
    findings = _envelope(
        payload,
        list_keys=("Findings", "findings"),
        single_marker=lambda p: bool(_g(p, "Type")) and isinstance(_g(p, "Resource"), Mapping),
    )
    for f in findings:
        ftype = _g(f, "Type")
        resource = _g(f, "Resource")
        if not isinstance(ftype, str) or not isinstance(resource, Mapping):
            continue
        account, region = _g(f, "AccountId"), _g(f, "Region")
        asset = guardduty_asset(resource, account=account, region=region)
        archived = bool(_g(_g(f, "Service") or {}, "Archived"))
        title, description = _g(f, "Title") or ftype, _g(f, "Description") or ""
        yield NormalizedVuln(
            cve_id=None,
            title=f"GuardDuty: {ftype}"[:255],
            severity=_guardduty_severity(_g(f, "Severity")),
            description=f"Amazon GuardDuty finding type {ftype}.",
            raw_payload={"finding_id": _g(f, "Id"), "arn": _g(f, "Arn"), "type": ftype},
            asset=asset,
            details=f"{title}\n\n{description}".strip(),
            location=_guardduty_location(resource),
            source_ref=_g(f, "Arn") or _g(f, "Id"),
            state="resolved" if archived else "open",
        )


# ---------------------------------------------------------------------------
# Inspector v2 (also ECR enhanced scanning)
# ---------------------------------------------------------------------------

_INSPECTOR_SYSTEM_TYPES = {
    "AWS_EC2_INSTANCE": "vm",
    "AWS_ECR_CONTAINER_IMAGE": "image",
    "AWS_LAMBDA_FUNCTION": "service",
    "AWS_ECR_REPOSITORY": "cloud_resource",
}


def inspector_asset(resource: Mapping, *, account: str | None) -> AssetRef | None:
    rtype, rid = resource.get("type"), resource.get("id")
    if not isinstance(rid, str) or not rid:
        return None
    region = resource.get("region")
    details = resource.get("details") if isinstance(resource.get("details"), Mapping) else {}
    if rtype == "AWS_ECR_CONTAINER_IMAGE":
        d = details.get("awsEcrContainerImage") or {}
        registry = d.get("registry") or account
        return ecr_asset(
            account=registry,
            repository=d.get("repositoryName") or _arn_tail(rid),
            digest=d.get("imageHash"),
            tags=d.get("imageTags") or [],
            region=region,
            arn=rid if rid.startswith("arn:") else None,
        )
    if rtype == "AWS_EC2_INSTANCE":
        d = details.get("awsEc2Instance") or {}
        arn = _ec2_arn(rid, region, account)
        return AssetRef(
            system_type="vm",
            name=_arn_tail(arn),
            ip_addresses=tuple((d.get("ipV4Addresses") or [])[:10]),
            operating_system=d.get("platform"),
            identifier=arn,
            cloud_provider="aws",
            cloud_account_id=account,
            cloud_region=region,
            cloud_resource_type="AwsEc2Instance",
            cloud_resource_id=arn,
        )
    ident = _lambda_arn(rid) if rtype == "AWS_LAMBDA_FUNCTION" else rid
    return AssetRef(
        system_type=_INSPECTOR_SYSTEM_TYPES.get(rtype, "cloud_resource"),
        name=_arn_tail(ident),
        identifier=ident,
        cloud_provider="aws",
        cloud_account_id=account,
        cloud_region=region,
        cloud_resource_type=str(rtype or "Other"),
        cloud_resource_id=ident if ident.startswith("arn:") else None,
    )


def _inspector_findings(findings: Iterable[Mapping]) -> Iterable[NormalizedVuln]:
    for f in findings:
        status = f.get("status")
        if status == "SUPPRESSED":
            continue
        state = "resolved" if status == "CLOSED" else "open"
        account = f.get("awsAccountId")
        severity = _LABEL_SEVERITY.get(str(f.get("severity") or "").upper())
        title, description = (f.get("title") or "").strip(), f.get("description")
        assets = [
            a
            for a in (inspector_asset(r, account=account) for r in f.get("resources") or [] if isinstance(r, Mapping))
            if a
        ]
        if not assets:
            continue
        arn = f.get("findingArn")
        pvd = f.get("packageVulnerabilityDetails")
        for asset in assets:
            if isinstance(pvd, Mapping) and pvd.get("vulnerabilityId"):
                vid = pvd["vulnerabilityId"]
                cve = _cve_or_none(vid)
                cvss = next((c for c in pvd.get("cvss") or [] if isinstance(c, Mapping)), {})
                pkgs = [p for p in pvd.get("vulnerablePackages") or [] if isinstance(p, Mapping)] or [{}]
                for pkg in pkgs:
                    yield NormalizedVuln(
                        cve_id=cve,
                        title=(title if cve else vid) or vid,
                        description=description,
                        severity=severity,
                        cvss_score=_float(cvss.get("baseScore")),
                        cvss_vector=cvss.get("scoringVector"),
                        cvss_version=cvss.get("version"),
                        references=tuple(pvd.get("referenceUrls") or ()) or None,
                        published_date=_date(pvd.get("vendorCreatedAt")),
                        raw_payload={
                            "finding_arn": arn,
                            "inspector_score": f.get("inspectorScore"),
                            "type": f.get("type"),
                        },
                        asset=asset,
                        package_name=pkg.get("name"),
                        installed_version=pkg.get("version"),
                        fixed_version=pkg.get("fixedInVersion"),
                        location=pkg.get("filePath"),
                        source_ref=arn,
                        state=state,
                    )
            else:
                if severity == "None" and state == "open":
                    continue
                kind = str(f.get("type") or "FINDING").replace("_", " ").lower()
                yield NormalizedVuln(
                    cve_id=None,
                    title=f"Inspector {kind}: {title}"[:255],
                    description=description,
                    severity=severity,
                    raw_payload={"finding_arn": arn, "type": f.get("type")},
                    asset=asset,
                    details=description,
                    source_ref=arn,
                    state=state,
                )


def parse_inspector(payload: Any) -> Iterable[NormalizedVuln]:
    findings = _envelope(payload, list_keys=("findings", "Findings"), single_marker=lambda p: "findingArn" in p)
    yield from _inspector_findings(findings)


# ---------------------------------------------------------------------------
# ECR basic scanning
# ---------------------------------------------------------------------------


def parse_ecr_scan(payload: Any, *, region: str | None = None, coverage=None) -> Iterable[NormalizedVuln]:
    if isinstance(payload, Mapping) and payload.get("detail-type") == "ECR Image Scan":
        raise AwsPayloadError(
            "ECR 'Image Scan' events carry only severity counts, not findings: use the AWS connector, "
            "upload 'aws ecr describe-image-scan-findings' output, or turn on enhanced scanning "
            "(Inspector findings)"
        )
    if not isinstance(payload, Mapping) or not isinstance(payload.get("imageScanFindings"), Mapping):
        raise AwsPayloadError("expected 'aws ecr describe-image-scan-findings' output (imageScanFindings)")
    scan = payload["imageScanFindings"]
    image = payload.get("imageId") or {}
    asset = ecr_asset(
        account=payload.get("registryId"),
        repository=payload.get("repositoryName") or "unknown",
        digest=image.get("imageDigest"),
        tags=[image.get("imageTag")] if image.get("imageTag") else [],
        region=region,
    )
    if coverage is not None:
        status = (payload.get("imageScanStatus") or {}).get("status")
        if status and status != "COMPLETE":
            raise AwsPayloadError("A full rescan requires a completed ECR report")
        if not any(isinstance(scan.get(k), list) for k in ("findings", "enhancedFindings")):
            raise AwsPayloadError("Missing ECR finding list")
        for key in ("findings", "enhancedFindings"):
            rows = scan.get(key, [])
            if not isinstance(rows, list) or any(not isinstance(row, Mapping) for row in rows):
                raise AwsPayloadError("Malformed ECR findings")
        if any(not row.get("name") for row in scan.get("findings", [])):
            raise AwsPayloadError("Incomplete ECR finding")
        if payload.get("repositoryName") and (image.get("imageDigest") or image.get("imageTag")):
            coverage.append(asset)
    for entry in scan.get("enhancedFindings") or []:
        if isinstance(entry, Mapping):
            results = list(_inspector_findings([entry]))
            if not results and coverage is not None:
                raise AwsPayloadError("Incomplete or suppressed enhanced ECR finding")
            yield from results
    for f in scan.get("findings") or []:
        if not isinstance(f, Mapping) or not f.get("name"):
            continue
        attrs = {a.get("key"): a.get("value") for a in f.get("attributes") or [] if isinstance(a, Mapping)}
        cve = _cve_or_none(f["name"])
        yield NormalizedVuln(
            cve_id=cve,
            title=f["name"],
            description=f.get("description"),
            severity=_LABEL_SEVERITY.get(str(f.get("severity") or "").upper()),
            cvss_score=_float(attrs.get("CVSS3_SCORE") or attrs.get("CVSS2_SCORE")),
            cvss_vector=attrs.get("CVSS3_VECTOR") or attrs.get("CVSS2_VECTOR"),
            references=(f["uri"],) if f.get("uri") else None,
            raw_payload={"ecr_finding": f.get("name")},
            asset=asset,
            package_name=attrs.get("package_name"),
            installed_version=attrs.get("package_version"),
            source_ref=f"{payload.get('repositoryName')}@{image.get('imageDigest')}",
        )


AWS_PARSERS = {
    "aws_securityhub": parse_securityhub,
    "aws_guardduty": parse_guardduty,
    "aws_inspector": parse_inspector,
    "aws_ecr": parse_ecr_scan,
}


def parse_aws_bytes(kind: str, data: bytes, *, coverage=None) -> Iterable[NormalizedVuln]:
    try:
        payload = json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise AwsPayloadError(f"invalid JSON: {exc}") from exc
    if coverage is not None:
        if isinstance(payload, Mapping) and (payload.get("nextToken") or payload.get("NextToken")):
            raise AwsPayloadError("A paginated response cannot be used as a full rescan")
        if kind == "aws_ecr":
            yield from parse_ecr_scan(payload, coverage=coverage)
            return
        # Only a complete export can support absence-based resolution.
        # Single events and filtered/suppressed records are ambiguous.
        entries = payload
        if isinstance(payload, Mapping):
            entries = payload.get("Findings", payload.get("findings"))
        if not isinstance(entries, list):
            raise AwsPayloadError("Use a complete findings list for a full rescan")
        for entry in entries:
            if not isinstance(entry, Mapping):
                raise AwsPayloadError("Invalid finding in full export")
            results = list(AWS_PARSERS[kind]([entry]))
            if not results:
                raise AwsPayloadError("Cannot reconcile an incomplete or suppressed AWS result")
            yield from results
        return
    yield from AWS_PARSERS[kind](payload)
