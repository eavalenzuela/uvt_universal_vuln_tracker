"""AWS security findings connector (v4.3.0).

Pulls findings from AWS on the plugin schedule and records them as systems
and findings, through the same parsers and ingest path as file imports and
webhooks (``services.aws_findings`` → ``services.finding_ingest``):

* Security Hub ``GetFindings`` (ASFF), including ARCHIVED records so findings
  AWS has closed are resolved here;
* Amazon Inspector ``ListFindings`` (EC2, ECR images incl. enhanced
  scanning, Lambda), ACTIVE and CLOSED;
* GuardDuty ``ListFindings`` + ``GetFindings`` per detector;
* ECR basic scanning ``DescribeImageScanFindings`` for the newest images of
  each repository (basic scan results are not in Security Hub or Inspector).

Credentials come from the default AWS chain of the process running the
plugin (env vars, the ECS task role, an EC2 instance profile, ...). For each
configured role ARN the connector calls ``sts:AssumeRole`` (with the external
ID, if set); with no role ARNs it uses the default credentials directly. No
AWS keys are stored in plugin config.

Reads are incremental: a cursor (newest ``UpdatedAt`` seen) per source,
account and region lives in ``external_source_state``. The first run looks
back ``initial_lookback_days``.

When Inspector or GuardDuty are pulled directly, their findings are excluded
from the Security Hub pull so the same finding is not ingested twice.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, date, datetime, timedelta
from typing import Any

from ..database import db
from ..models import Team
from ..services.aws_findings import parse_ecr_scan, parse_guardduty, parse_inspector, parse_securityhub
from ..services.finding_ingest import IngestResult, ingest_results
from ..services.vuln_ingest import NormalizedVuln
from .base import BasePlugin
from .state import get_external_source_state, upsert_external_source_state

logger = logging.getLogger(__name__)

SOURCES = ("securityhub", "inspector", "guardduty", "ecr")
_SEVERITY_ORDER = ["None", "Low", "Medium", "High", "Critical"]
_LABELS_AT_LEAST = {
    "Low": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
    "Medium": ["MEDIUM", "HIGH", "CRITICAL"],
    "High": ["HIGH", "CRITICAL"],
    "Critical": ["CRITICAL"],
}
_GUARDDUTY_MIN = {"Low": 1, "Medium": 4, "High": 7, "Critical": 9}
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$")
_REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")
_ACCOUNT = re.compile(r"^\d{12}$")


class AwsConnectorError(RuntimeError):
    pass


def _split(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = re.split(r"[\s,]+", str(value or ""))
    return [str(i).strip() for i in items if str(i).strip()]


def _jsonable(obj: Any) -> Any:
    """boto3 returns datetimes; the parsers (and observation rows) want JSON."""

    def default(o):
        if isinstance(o, (datetime, date)):
            return o.isoformat()
        return str(o)

    return json.loads(json.dumps(obj, default=default))


def _iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat()
    return value if isinstance(value, str) else None


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _default_session_factory(role_arn: str | None, external_id: str | None, region: str):
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:  # pragma: no cover - boto3 ships in requirements
        raise AwsConnectorError("boto3 is not installed") from exc
    base = boto3.session.Session(region_name=region)
    config = Config(retries={"mode": "standard", "max_attempts": 8}, user_agent_extra="uvt-aws-connector")
    if not role_arn:
        return lambda service: base.client(service, region_name=region, config=config)
    params = {"RoleArn": role_arn, "RoleSessionName": "uvt-aws-connector", "DurationSeconds": 3600}
    if external_id:
        params["ExternalId"] = external_id
    creds = base.client("sts", config=config).assume_role(**params)["Credentials"]
    assumed = boto3.session.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )
    return lambda service: assumed.client(service, region_name=region, config=config)


class AwsSecurityFindingsPlugin(BasePlugin):
    plugin_id = "aws-security-findings"
    display_name = "AWS security findings (Security Hub, Inspector, GuardDuty, ECR)"
    version = "1.0.0"
    capabilities = ("findings_source", "aws")
    config_schema = {
        "fields": [
            {
                "name": "team_id",
                "label": "Team that owns the findings (ID)",
                "type": "integer",
                "required": True,
                "help": "Systems and findings are created in this team.",
            },
            {
                "name": "account_teams",
                "label": "Per-account teams",
                "type": "string",
                "help": "Optional: 111111111111=3, 222222222222=5 sends each account's findings to another team.",
            },
            {
                "name": "role_arns",
                "label": "Role ARNs to assume",
                "type": "string",
                "help": "One per account, comma-separated. Empty: use the server's own AWS credentials.",
            },
            {
                "name": "external_id",
                "label": "External ID",
                "type": "string",
                "secret": True,
                "help": "Passed to sts:AssumeRole if the roles' trust policies require it.",
            },
            {
                "name": "regions",
                "label": "Regions",
                "type": "string",
                "required": True,
                "default": "us-east-1",
                "help": "Comma-separated, e.g. us-east-1, eu-west-1.",
            },
            {
                "name": "sources",
                "label": "Sources",
                "type": "string",
                "default": "securityhub",
                "help": "Any of securityhub, inspector, guardduty, ecr. Security Hub already aggregates "
                "Inspector and GuardDuty; pull those directly only if Security Hub is not enabled.",
            },
            {
                "name": "min_severity",
                "label": "Minimum severity",
                "type": "string",
                "default": "Medium",
                "help": "Low, Medium, High or Critical. Lower ones are skipped (closures always apply).",
            },
            {
                "name": "include_compliance",
                "label": "Include Security Hub control checks",
                "type": "boolean",
                "default": True,
            },
            {
                "name": "ecr_repositories",
                "label": "ECR repositories (basic scanning)",
                "type": "string",
                "help": "Comma-separated; empty means every repository.",
            },
            {
                "name": "ecr_images_per_repository",
                "label": "Newest ECR images per repository",
                "type": "integer",
                "default": 3,
            },
            {"name": "initial_lookback_days", "label": "First run looks back (days)", "type": "integer", "default": 30},
            {"name": "max_findings_per_run", "label": "Most findings per run", "type": "integer", "default": 20000},
        ],
    }

    # Tests swap this for fakes; it returns ``client(service_name)``.
    session_factory: Callable[[str | None, str | None, str], Callable[[str], Any]] = staticmethod(
        _default_session_factory
    )

    # ------------------------------------------------------------------ config

    def _settings(self) -> dict:
        c = self.config
        try:
            team_id = int(c.get("team_id"))
        except (TypeError, ValueError):
            raise AwsConnectorError("team_id is required: the team that owns AWS systems and findings") from None
        if db.session.get(Team, team_id) is None:
            raise AwsConnectorError(f"team {team_id} does not exist")
        account_teams = {}
        for pair in _split(c.get("account_teams")):
            account, _, team = pair.partition("=")
            if not _ACCOUNT.match(account.strip()) or not team.strip().isdigit():
                raise AwsConnectorError(f"account_teams entry {pair!r} must look like 111111111111=3")
            if db.session.get(Team, int(team)) is None:
                raise AwsConnectorError(f"account_teams: team {team} does not exist")
            account_teams[account.strip()] = int(team)
        roles = _split(c.get("role_arns"))
        for arn in roles:
            if not _ROLE_ARN.match(arn):
                raise AwsConnectorError(f"{arn!r} is not an IAM role ARN")
        regions = _split(c.get("regions"))
        if not regions or any(not _REGION.match(r) for r in regions):
            raise AwsConnectorError("regions must be AWS region codes, e.g. us-east-1")
        sources = [s.lower() for s in _split(c.get("sources") or "securityhub")]
        unknown = set(sources) - set(SOURCES)
        if unknown:
            raise AwsConnectorError(f"unknown sources {sorted(unknown)}; choose from {list(SOURCES)}")
        min_sev = str(c.get("min_severity") or "Medium").capitalize()
        if min_sev not in _LABELS_AT_LEAST:
            raise AwsConnectorError("min_severity must be Low, Medium, High or Critical")
        return {
            "team_id": team_id,
            "account_teams": account_teams,
            "roles": roles or [None],
            "external_id": c.get("external_id") or None,
            "regions": regions,
            "sources": sources,
            "min_severity": min_sev,
            "include_compliance": c.get("include_compliance", True) is not False,
            "ecr_repositories": _split(c.get("ecr_repositories")),
            "ecr_images": max(1, min(int(c.get("ecr_images_per_repository") or 3), 50)),
            "lookback": max(1, min(int(c.get("initial_lookback_days") or 30), 365)),
            "max_findings": max(1, int(c.get("max_findings_per_run") or 20000)),
        }

    # --------------------------------------------------------------------- run

    def run(self) -> dict[str, Any]:
        s = self._settings()
        now = datetime.now(UTC)
        totals = IngestResult()
        errors: list[str] = []
        pulls: list[dict] = []
        budget = {"left": s["max_findings"]}
        for role in s["roles"]:
            account = _ROLE_ARN.match(role).group(1) if role else None
            for region in s["regions"]:
                try:
                    client = self.session_factory(role, s["external_id"], region)
                except Exception as exc:  # AccessDenied on AssumeRole, no credentials, ...
                    errors.append(f"{role or 'default credentials'} {region}: {_short(exc)}")
                    continue
                for source in s["sources"]:
                    if budget["left"] <= 0:
                        break
                    key = f"{source}:{account or 'default'}:{region}"
                    try:
                        pulled = self._pull(source, client, key, region, s, now, totals, budget)
                        pulls.append({"source": source, "account": account, "region": region, **pulled})
                    except Exception as exc:
                        db.session.rollback()
                        logger.warning("aws connector %s failed: %s", key, exc)
                        errors.append(f"{key}: {_short(exc)}")
        if errors and not pulls:
            raise AwsConnectorError("; ".join(errors[:10]))
        stats = {
            **totals.as_dict(),
            "items_processed": totals.vulnerabilities + totals.findings_resolved,
            "pulls": pulls,
            "errors": errors,
            "truncated": budget["left"] <= 0,
        }
        return {"status": "partial" if errors else "success", "stats": stats}

    def _pull(self, source, client, key, region, s, now, totals, budget) -> dict:
        state = get_external_source_state(self.plugin_id, key)
        since = _parse_dt(state.last_cursor) if state and state.last_cursor else None
        since = since or now - timedelta(days=s["lookback"])
        pages = {
            "securityhub": self._securityhub_pages,
            "inspector": self._inspector_pages,
            "guardduty": self._guardduty_pages,
            "ecr": self._ecr_pages,
        }[source](client, since, region, s)
        seen = 0
        cursor = since
        for items, page_cursor in pages:
            batch = [i for i in items if _keep(i, s["min_severity"])]
            for team_id, group in _by_team(batch, s).items():
                result = ingest_results(
                    group, source_label=f"aws-connector:{key}", source=f"aws:{source}", team_id=team_id
                )
                _add(totals, result)
            db.session.commit()
            seen += len(items)
            budget["left"] -= len(items)
            if page_cursor and page_cursor > cursor:
                cursor = page_cursor
                # Sorted sources commit their cursor per page, so a run cut
                # short by the budget resumes where it stopped.
                upsert_external_source_state(self.plugin_id, key, last_cursor=cursor.isoformat(), last_sync_at=now)
            if budget["left"] <= 0:
                break
        upsert_external_source_state(self.plugin_id, key, last_cursor=cursor.isoformat(), last_sync_at=now)
        db.session.commit()
        return {"results": seen, "since": since.isoformat()}

    # ----------------------------------------------------------------- sources

    def _securityhub_pages(self, client, since, region, s) -> Iterator[tuple[list[NormalizedVuln], datetime | None]]:
        hub = client("securityhub")
        filters: dict[str, list] = {
            "UpdatedAt": [{"Start": since.isoformat(), "End": "2999-12-31T00:00:00Z"}],
            "SeverityLabel": [{"Value": v, "Comparison": "EQUALS"} for v in _LABELS_AT_LEAST[s["min_severity"]]],
        }
        skip = [p for p, src in (("Inspector", "inspector"), ("GuardDuty", "guardduty")) if src in s["sources"]]
        if not s["include_compliance"]:
            skip.append("Security Hub")
        if skip:
            filters["ProductName"] = [{"Value": p, "Comparison": "NOT_EQUALS"} for p in skip]
        paginator = hub.get_paginator("get_findings")
        for page in paginator.paginate(
            Filters=filters,
            SortCriteria=[{"Field": "UpdatedAt", "SortOrder": "asc"}],
            PaginationConfig={"PageSize": 100},
        ):
            raw = _jsonable(page.get("Findings") or [])
            newest = max((_parse_dt(f.get("UpdatedAt")) for f in raw if f.get("UpdatedAt")), default=None)
            yield list(parse_securityhub({"Findings": raw})), newest

    def _inspector_pages(self, client, since, region, s):
        inspector = client("inspector2")
        criteria = {
            "updatedAt": [{"startInclusive": since}],
            "findingStatus": [{"comparison": "EQUALS", "value": v} for v in ("ACTIVE", "CLOSED")],
            "severity": [{"comparison": "EQUALS", "value": v} for v in _LABELS_AT_LEAST[s["min_severity"]]],
        }
        paginator = inspector.get_paginator("list_findings")
        newest = None
        for page in paginator.paginate(filterCriteria=criteria, PaginationConfig={"PageSize": 100}):
            raw = _jsonable(page.get("findings") or [])
            for f in raw:
                dt = _parse_dt(f.get("updatedAt"))
                newest = dt if dt and (newest is None or dt > newest) else newest
            # Unsorted: the cursor moves only once the whole pass is done.
            yield list(parse_inspector({"findings": raw})), None
        yield [], newest

    def _guardduty_pages(self, client, since, region, s):
        gd = client("guardduty")
        detectors = []
        for page in gd.get_paginator("list_detectors").paginate():
            detectors.extend(page.get("DetectorIds") or [])
        criterion = {
            "updatedAt": {"Gte": int(since.timestamp() * 1000)},
            "severity": {"Gte": _GUARDDUTY_MIN[s["min_severity"]]},
        }
        overall = None
        for detector in detectors:
            paginator = gd.get_paginator("list_findings")
            for page in paginator.paginate(
                DetectorId=detector,
                FindingCriteria={"Criterion": criterion},
                SortCriteria={"AttributeName": "updatedAt", "OrderBy": "ASC"},
                PaginationConfig={"PageSize": 50},
            ):
                ids = page.get("FindingIds") or []
                if not ids:
                    continue
                raw = _jsonable(gd.get_findings(DetectorId=detector, FindingIds=ids).get("Findings") or [])
                newest = max((_parse_dt(f.get("UpdatedAt")) for f in raw if f.get("UpdatedAt")), default=None)
                if newest and (overall is None or newest > overall):
                    overall = newest
                # Sorted within a detector; with several detectors in a region
                # (rare) the cursor only moves once all are done.
                yield list(parse_guardduty({"Findings": raw})), newest if len(detectors) == 1 else None
        yield [], overall

    def _ecr_pages(self, client, since, region, s):
        ecr = client("ecr")
        wanted = set(s["ecr_repositories"])
        repos = []
        for page in ecr.get_paginator("describe_repositories").paginate():
            repos.extend(r for r in page.get("repositories") or [] if not wanted or r.get("repositoryName") in wanted)
        for repo in repos:
            name = repo["repositoryName"]
            images = []
            for page in ecr.get_paginator("describe_images").paginate(
                repositoryName=name,
                registryId=repo.get("registryId"),
                filter={"tagStatus": "TAGGED"},
            ):
                images.extend(page.get("imageDetails") or [])
            images.sort(key=lambda i: _iso(i.get("imagePushedAt")) or "", reverse=True)
            for image in images[: s["ecr_images"]]:
                status = (image.get("imageScanStatus") or {}).get("status")
                if status not in (None, "COMPLETE", "ACTIVE"):
                    continue
                image_id = {"imageDigest": image["imageDigest"]}
                findings, enhanced = [], []
                try:
                    for page in ecr.get_paginator("describe_image_scan_findings").paginate(
                        repositoryName=name,
                        registryId=repo.get("registryId"),
                        imageId=image_id,
                    ):
                        scan = page.get("imageScanFindings") or {}
                        findings.extend(scan.get("findings") or [])
                        enhanced.extend(scan.get("enhancedFindings") or [])
                except Exception as exc:  # ScanNotFoundException: never scanned
                    if "ScanNotFound" in type(exc).__name__ or "ScanNotFound" in str(exc):
                        continue
                    raise
                tags = image.get("imageTags") or []
                payload = _jsonable(
                    {
                        "registryId": repo.get("registryId"),
                        "repositoryName": name,
                        "imageId": {"imageDigest": image["imageDigest"], "imageTag": tags[0] if tags else None},
                        "imageScanFindings": {"findings": findings, "enhancedFindings": enhanced},
                    }
                )
                yield list(parse_ecr_scan(payload, region=region)), None


def _short(exc: Exception) -> str:
    return f"{type(exc).__name__}: {exc}"[:300]


def _keep(item: NormalizedVuln, min_severity: str) -> bool:
    if item.state == "resolved":
        return True
    sev = item.severity if item.severity in _SEVERITY_ORDER else "Medium"
    return _SEVERITY_ORDER.index(sev) >= _SEVERITY_ORDER.index(min_severity)


def _by_team(items: Iterable[NormalizedVuln], s: dict) -> dict[int, list[NormalizedVuln]]:
    groups: dict[int, list[NormalizedVuln]] = {}
    for item in items:
        account = item.asset.cloud_account_id if item.asset else None
        team = s["account_teams"].get(account or "", s["team_id"])
        groups.setdefault(team, []).append(item)
    return groups


def _add(total: IngestResult, part: IngestResult) -> None:
    for field in (
        "vulnerabilities",
        "systems_created",
        "systems_matched",
        "findings_created",
        "findings_updated",
        "findings_reopened",
        "findings_resolved",
        "results_without_system",
    ):
        setattr(total, field, getattr(total, field) + getattr(part, field))
