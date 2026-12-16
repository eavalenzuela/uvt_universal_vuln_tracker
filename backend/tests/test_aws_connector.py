"""v4.3.0: AWS security findings connector (plugin ``aws-security-findings``).

AWS is faked at the client level (``session_factory``), so these tests check
the request filters the connector sends, cursor handling, dedup between
Security Hub and direct sources, per-account teams, and error handling,
without network access.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from backend.database import db
from backend.models import ExternalSourceState, Finding, System, Team
from backend.plugins.aws_security import AwsConnectorError, AwsSecurityFindingsPlugin
from backend.plugins.registry import PluginRegistry, load_plugins
from backend.plugins.runner import run_plugin

from backend.tests.test_finding_ingest import ACCOUNT, DIGEST, REGION, _asff_control_on_ecs_service, _asff_inspector_ecr

OTHER_ACCOUNT = "210987654321"


class FakePaginator:
    def __init__(self, client, op):
        self.client, self.op = client, op

    def paginate(self, **kwargs):
        self.client.calls.append((self.op, kwargs))
        yield from self.client.pages.get(self.op, [{}])


class FakeClient:
    def __init__(self, pages=None, responses=None):
        self.pages = pages or {}
        self.responses = responses or {}
        self.calls = []

    def get_paginator(self, op):
        return FakePaginator(self, op)

    def __getattr__(self, op):  # direct calls, e.g. guardduty.get_findings
        def call(**kwargs):
            self.calls.append((op, kwargs))
            return self.responses[op]

        return call


def _install(monkeypatch, clients: dict, *, seen: list | None = None, fail=None):
    """clients: {(role, region): {service: FakeClient}}; role None = default creds."""

    def factory(role, external_id, region):
        if seen is not None:
            seen.append((role, external_id, region))
        if fail and (role, region) in fail:
            raise RuntimeError("AccessDenied: not authorized to perform sts:AssumeRole")
        services = clients.get((role, region), {})
        return lambda service: services.setdefault(service, FakeClient())

    monkeypatch.setattr(AwsSecurityFindingsPlugin, "session_factory", staticmethod(factory))


@pytest.fixture()
def team_ids(app):
    with app.app_context():
        a = Team(name="Cloud A", slug="cloud-a", is_default=False)
        b = Team(name="Cloud B", slug="cloud-b", is_default=False)
        db.session.add_all([a, b])
        db.session.commit()
        return a.id, b.id


def _run(app, config):
    with app.app_context():
        return AwsSecurityFindingsPlugin(config).run()


def _hub_page(*findings):
    for f in findings:
        f.setdefault("UpdatedAt", "2026-12-12T10:00:00Z")
    return {"Findings": list(findings)}


def test_securityhub_pull_creates_findings_and_advances_cursor(app, monkeypatch, team_ids):
    hub = FakeClient(
        pages={"get_findings": [_hub_page(_asff_inspector_ecr()), _hub_page(_asff_control_on_ecs_service())]}
    )
    _install(monkeypatch, {(None, REGION): {"securityhub": hub}})
    out = _run(app, {"team_id": team_ids[0], "regions": REGION})
    assert out["status"] == "success"
    assert out["stats"]["findings_created"] == 2 and out["stats"]["systems_created"] == 2

    op, kwargs = hub.calls[0]
    assert op == "get_findings"
    assert kwargs["SortCriteria"] == [{"Field": "UpdatedAt", "SortOrder": "asc"}]
    assert {f["Value"] for f in kwargs["Filters"]["SeverityLabel"]} == {"MEDIUM", "HIGH", "CRITICAL"}
    assert "ProductName" not in kwargs["Filters"]  # nothing pulled directly, nothing excluded
    with app.app_context():
        assert {s.team_id for s in System.query.all()} == {team_ids[0]}
        assert Finding.query.filter_by(source="aws:securityhub").count() == 2
        state = ExternalSourceState.query.filter_by(
            plugin_id="aws-security-findings", source_key=f"securityhub:default:{REGION}"
        ).one()
        assert state.last_cursor.startswith("2026-12-12T10:00:00")

    # Second run starts from the stored cursor and resolves what AWS archived.
    archived = _asff_control_on_ecs_service()
    archived["RecordState"] = "ARCHIVED"
    archived["UpdatedAt"] = "2026-12-13T09:00:00Z"
    hub2 = FakeClient(pages={"get_findings": [_hub_page(archived)]})
    _install(monkeypatch, {(None, REGION): {"securityhub": hub2}})
    out = _run(app, {"team_id": team_ids[0], "regions": REGION})
    assert out["stats"]["findings_resolved"] == 1
    assert hub2.calls[0][1]["Filters"]["UpdatedAt"][0]["Start"].startswith("2026-12-12T10:00:00")


def test_direct_sources_are_excluded_from_securityhub_and_compliance_toggle(app, monkeypatch, team_ids):
    hub = FakeClient()
    _install(monkeypatch, {(None, REGION): {"securityhub": hub}})
    _run(
        app,
        {
            "team_id": team_ids[0],
            "regions": REGION,
            "sources": "securityhub, inspector, guardduty",
            "include_compliance": False,
            "min_severity": "High",
        },
    )
    hub_filters = next(kw for op, kw in hub.calls if op == "get_findings")["Filters"]
    assert {f["Value"] for f in hub_filters["ProductName"]} == {"Inspector", "GuardDuty", "Security Hub"}
    assert {f["Value"] for f in hub_filters["SeverityLabel"]} == {"HIGH", "CRITICAL"}


def test_inspector_and_guardduty_direct(app, monkeypatch, team_ids):
    inspector_finding = {
        "findingArn": f"arn:aws:inspector2:{REGION}:{ACCOUNT}:finding/1",
        "awsAccountId": ACCOUNT,
        "type": "PACKAGE_VULNERABILITY",
        "severity": "HIGH",
        "status": "ACTIVE",
        "title": "CVE-2099-0601 - glibc",
        "updatedAt": datetime(2026, 12, 12, 8, 0, tzinfo=timezone.utc),  # boto3 returns datetimes
        "resources": [
            {
                "type": "AWS_LAMBDA_FUNCTION",
                "id": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:billing:3",
                "region": REGION,
            }
        ],
        "packageVulnerabilityDetails": {
            "vulnerabilityId": "CVE-2099-0601",
            "vulnerablePackages": [{"name": "glibc", "version": "2.26"}],
        },
    }
    gd_finding = {
        "Id": "f1",
        "Arn": f"arn:aws:guardduty:{REGION}:{ACCOUNT}:detector/d1/finding/f1",
        "AccountId": ACCOUNT,
        "Region": REGION,
        "Type": "UnauthorizedAccess:EC2/SSHBruteForce",
        "Severity": 5.0,
        "UpdatedAt": "2026-12-12T09:30:00.000Z",
        "Title": "SSH brute force against i-0abc",
        "Resource": {"ResourceType": "Instance", "InstanceDetails": {"InstanceId": "i-0abc"}},
        "Service": {"Archived": False},
    }
    inspector = FakeClient(pages={"list_findings": [{"findings": [inspector_finding]}]})
    guardduty = FakeClient(
        pages={"list_detectors": [{"DetectorIds": ["d1"]}], "list_findings": [{"FindingIds": ["f1"]}]},
        responses={"get_findings": {"Findings": [gd_finding]}},
    )
    _install(monkeypatch, {(None, REGION): {"inspector2": inspector, "guardduty": guardduty}})
    out = _run(app, {"team_id": team_ids[0], "regions": REGION, "sources": "inspector,guardduty"})
    assert out["stats"]["findings_created"] == 2, out
    gd_criteria = next(kw for op, kw in guardduty.calls if op == "list_findings")["FindingCriteria"]["Criterion"]
    assert gd_criteria["severity"] == {"Gte": 4}
    with app.app_context():
        fn = System.query.filter_by(cloud_resource_type="AWS_LAMBDA_FUNCTION").one()
        assert fn.identifier == f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:billing"  # qualifier dropped
        vm = System.query.filter_by(system_type="vm").one()
        assert vm.identifier == f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-0abc"
        cursors = {s.source_key: s.last_cursor for s in ExternalSourceState.query.all()}
        assert cursors[f"inspector:default:{REGION}"].startswith("2026-12-12T08:00:00")
        assert cursors[f"guardduty:default:{REGION}"].startswith("2026-12-12T09:30:00")


def test_ecr_basic_scan_pulls_newest_images(app, monkeypatch, team_ids):
    old = datetime(2026, 1, 1, tzinfo=timezone.utc)
    new = datetime(2026, 12, 1, tzinfo=timezone.utc)
    ecr = FakeClient(
        pages={
            "describe_repositories": [
                {
                    "repositories": [
                        {"repositoryName": "payments", "registryId": ACCOUNT},
                        {"repositoryName": "ignored", "registryId": ACCOUNT},
                    ]
                }
            ],
            "describe_images": [
                {
                    "imageDetails": [
                        {"imageDigest": "sha256:" + "00" * 32, "imageTags": ["old"], "imagePushedAt": old},
                        {
                            "imageDigest": DIGEST,
                            "imageTags": ["1.4.2"],
                            "imagePushedAt": new,
                            "imageScanStatus": {"status": "COMPLETE"},
                        },
                    ]
                }
            ],
            "describe_image_scan_findings": [
                {
                    "imageScanFindings": {
                        "findings": [
                            {
                                "name": "CVE-2099-0202",
                                "severity": "HIGH",
                                "attributes": [
                                    {"key": "package_name", "value": "zlib"},
                                    {"key": "package_version", "value": "1.2.11"},
                                ],
                            },
                        ]
                    }
                }
            ],
        }
    )
    _install(monkeypatch, {(None, REGION): {"ecr": ecr}})
    out = _run(
        app,
        {
            "team_id": team_ids[0],
            "regions": REGION,
            "sources": "ecr",
            "ecr_repositories": "payments",
            "ecr_images_per_repository": 1,
        },
    )
    assert out["stats"]["findings_created"] == 1
    scans = [kw for op, kw in ecr.calls if op == "describe_image_scan_findings"]
    assert [kw["imageId"]["imageDigest"] for kw in scans] == [DIGEST]  # only the newest image
    assert [kw["repositoryName"] for op, kw in ecr.calls if op == "describe_images"] == ["payments"]
    with app.app_context():
        image = System.query.one()
        assert image.identifier == f"ecr:{ACCOUNT}/payments@{DIGEST}" and image.cloud_region == REGION


def test_roles_external_id_account_teams_and_partial_failure(app, monkeypatch, team_ids):
    role_a = f"arn:aws:iam::{ACCOUNT}:role/uvt-read"
    role_b = f"arn:aws:iam::{OTHER_ACCOUNT}:role/uvt-read"
    other = _asff_inspector_ecr()
    other["AwsAccountId"] = OTHER_ACCOUNT
    other["Resources"][0]["Details"]["AwsEcrContainerImage"]["RegistryId"] = OTHER_ACCOUNT
    seen = []
    _install(
        monkeypatch,
        {
            (role_a, REGION): {"securityhub": FakeClient(pages={"get_findings": [_hub_page(_asff_inspector_ecr())]})},
            (role_b, REGION): {"securityhub": FakeClient(pages={"get_findings": [_hub_page(other)]})},
        },
        seen=seen,
        fail={(role_b, "eu-west-1")},
    )
    out = _run(
        app,
        {
            "team_id": team_ids[0],
            "account_teams": f"{OTHER_ACCOUNT}={team_ids[1]}",
            "role_arns": f"{role_a}, {role_b}",
            "external_id": "ext-123",
            "regions": f"{REGION}, eu-west-1",
        },
    )
    assert out["status"] == "partial"
    assert len(out["stats"]["errors"]) == 1 and "AccessDenied" in out["stats"]["errors"][0]
    assert {s[1] for s in seen} == {"ext-123"}
    with app.app_context():
        teams = {s.cloud_account_id: s.team_id for s in System.query.all()}
        assert teams == {ACCOUNT: team_ids[0], OTHER_ACCOUNT: team_ids[1]}


def test_everything_failing_raises_and_bad_config_is_explained(app, monkeypatch, team_ids):
    _install(monkeypatch, {}, fail={(None, REGION)})
    with pytest.raises(AwsConnectorError, match="AccessDenied"):
        _run(app, {"team_id": team_ids[0], "regions": REGION})
    for bad, message in (
        ({"regions": REGION}, "team_id"),
        ({"team_id": 99999, "regions": REGION}, "does not exist"),
        ({"team_id": team_ids[0], "regions": "mars-1"}, "region"),
        ({"team_id": team_ids[0], "regions": REGION, "sources": "macie"}, "unknown sources"),
        ({"team_id": team_ids[0], "regions": REGION, "role_arns": "arn:aws:iam::1:user/x"}, "role ARN"),
        ({"team_id": team_ids[0], "regions": REGION, "account_teams": "abc=1"}, "account_teams"),
    ):
        with pytest.raises(AwsConnectorError, match=message):
            _run(app, bad)


def test_budget_truncates_and_runner_records_stats(app, monkeypatch, team_ids):
    pages = [_hub_page(_asff_inspector_ecr()), _hub_page(_asff_control_on_ecs_service())]
    pages[1]["Findings"][0]["UpdatedAt"] = "2026-12-12T11:00:00Z"
    _install(monkeypatch, {(None, REGION): {"securityhub": FakeClient(pages={"get_findings": pages})}})
    with app.app_context():
        registry = PluginRegistry()
        load_plugins(registry, import_paths=[])
        run = run_plugin(
            registry,
            "aws-security-findings",
            config={"team_id": team_ids[0], "regions": REGION, "max_findings_per_run": 1},
        )
        assert run.status == "success", run.error
        stats = run.stats_json
        assert stats["truncated"] is True and stats["findings_created"] == 1
        # The cursor stopped after the first page, so the next run resumes there.
        state = ExternalSourceState.query.filter_by(source_key=f"securityhub:default:{REGION}").one()
        assert state.last_cursor.startswith("2026-12-12T10:00:00")


def test_first_run_lookback(app, monkeypatch, team_ids):
    hub = FakeClient()
    _install(monkeypatch, {(None, REGION): {"securityhub": hub}})
    _run(app, {"team_id": team_ids[0], "regions": REGION, "initial_lookback_days": 7})
    start = datetime.fromisoformat(hub.calls[0][1]["Filters"]["UpdatedAt"][0]["Start"])
    assert abs((datetime.now(timezone.utc) - start) - timedelta(days=7)) < timedelta(minutes=5)


def test_every_request_matches_the_real_aws_api_shapes(app, monkeypatch, team_ids):
    """The fakes accept anything, so validate what the connector would send
    against botocore's service models (no network, no credentials)."""
    botocore_session = pytest.importorskip("botocore.session").get_session()
    from botocore.validate import validate_parameters

    clients = {
        "securityhub": FakeClient(),
        "inspector2": FakeClient(),
        "guardduty": FakeClient(
            pages={"list_detectors": [{"DetectorIds": ["d1"]}], "list_findings": [{"FindingIds": ["f1"]}]},
            responses={"get_findings": {"Findings": []}},
        ),
        "ecr": FakeClient(
            pages={
                "describe_repositories": [{"repositories": [{"repositoryName": "payments", "registryId": ACCOUNT}]}],
                "describe_images": [{"imageDetails": [{"imageDigest": DIGEST, "imageTags": ["1"]}]}],
                "describe_image_scan_findings": [{"imageScanFindings": {"findings": []}}],
            }
        ),
    }
    _install(monkeypatch, {(None, REGION): clients})
    _run(app, {"team_id": team_ids[0], "regions": REGION, "sources": "securityhub,inspector,guardduty,ecr"})

    checked = 0
    for service, client in clients.items():
        model = botocore_session.get_service_model(service)
        for op, kwargs in client.calls:
            operation = model.operation_model("".join(part.capitalize() for part in op.split("_")))
            params = {k: v for k, v in kwargs.items() if k != "PaginationConfig"}
            validate_parameters(params, operation.input_shape)  # raises ParamValidationError
            checked += 1
    assert checked >= 7
