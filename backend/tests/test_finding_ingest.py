"""v4 step 3: imports and webhooks create systems and findings.

Scanner results name the asset they were seen on; that asset is matched to a
system in the importing team (or created), and the finding for (CVE, system)
is created, refreshed, or reopened. AWS resources (ECR images, ECS services,
EC2 instances, ...) and AWS security findings (Security Hub, GuardDuty,
Inspector, ECR scans) are first-class.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import time
from datetime import UTC

import pytest

from backend.database import db
from backend.models import AuditLog, Finding, FindingObservation, System, Team, UserTeam, Vulnerability
from backend.services.aws_findings import parse_ecr_scan, parse_guardduty, parse_inspector, parse_securityhub
from backend.services.scanner_imports import parse_nessus, parse_qualys_csv
from backend.services.webhook_ingest import _parse_trivy


def _signed_headers(secret: str, body: bytes) -> dict:
    ts = str(int(time.time()))
    key = hashlib.sha256(secret.encode()).hexdigest().encode()
    sig = hmac.new(key, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return {"Content-Type": "application/json", "X-UVT-Timestamp": ts, "X-UVT-Signature": f"sha256={sig}"}


ACCOUNT = "123456789012"
REGION = "us-east-1"
DIGEST = "sha256:" + "ab" * 32

NESSUS = b"""<?xml version="1.0"?>
<NessusClientData_v2><Report name="weekly">
  <ReportHost name="10.0.0.5">
    <HostProperties>
      <tag name="host-ip">10.0.0.5</tag>
      <tag name="host-fqdn">Web-01.corp.example</tag>
      <tag name="operating-system">Ubuntu 22.04</tag>
    </HostProperties>
    <ReportItem port="443" protocol="tcp" severity="3" pluginID="1001" pluginName="OpenSSL multiple vulns">
      <cve>CVE-2099-0001</cve><cve>CVE-2099-0002</cve>
      <description>Two bugs.</description>
    </ReportItem>
    <ReportItem port="0" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information"/>
  </ReportHost>
  <ReportHost name="db-01">
    <HostProperties><tag name="host-ip">10.0.0.9</tag></HostProperties>
    <ReportItem port="5432" protocol="tcp" severity="4" pluginID="1002" pluginName="PostgreSQL RCE">
      <cve>CVE-2099-0003</cve>
    </ReportItem>
  </ReportHost>
</Report></NessusClientData_v2>
"""

NESSUS_RESCAN = b"""<?xml version="1.0"?>
<NessusClientData_v2><Report name="weekly">
  <ReportHost name="10.0.0.5">
    <HostProperties><tag name="host-ip">10.0.0.5</tag><tag name="host-fqdn">web-01.corp.example</tag></HostProperties>
    <ReportItem port="443" protocol="tcp" severity="3" pluginID="1001" pluginName="OpenSSL multiple vulns">
      <cve>CVE-2099-0001</cve>
    </ReportItem>
  </ReportHost>
</Report></NessusClientData_v2>
"""

QUALYS = (
    b"IP,DNS,NetBIOS,OS,QID,Title,Severity,CVE ID,Port,Protocol,Vuln Status\n"
    b'10.1.1.1,app-01.corp.example,APP01,Windows,9001,Thing broken,5,"CVE-2099-0101, CVE-2099-0102",3389,tcp,Active\n'
    b"10.1.1.1,app-01.corp.example,APP01,Windows,9002,Old bug,3,CVE-2099-0103,445,tcp,Fixed\n"
)

TRIVY_ECR = {
    "ArtifactName": f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/payments:1.4.2",
    "ArtifactType": "container_image",
    "Metadata": {"RepoDigests": [f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/payments@{DIGEST}"]},
    "Results": [
        {
            "Target": "app/requirements.txt",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2099-0201",
                    "PkgName": "requests",
                    "InstalledVersion": "2.0.0",
                    "FixedVersion": "2.31.0",
                    "Severity": "HIGH",
                    "Title": "requests leaks headers",
                }
            ],
        }
    ],
}


def _asff_inspector_ecr():
    return {
        "SchemaVersion": "2018-10-08",
        "Id": f"arn:aws:inspector2:{REGION}:{ACCOUNT}:finding/abc",
        "ProductArn": f"arn:aws:securityhub:{REGION}::product/aws/inspector",
        "ProductName": "Inspector",
        "AwsAccountId": ACCOUNT,
        "Region": REGION,
        "Title": "CVE-2099-0201 - requests",
        "Description": "requests leaks headers",
        "Severity": {"Label": "HIGH"},
        "RecordState": "ACTIVE",
        "Workflow": {"Status": "NEW"},
        "Resources": [
            {
                "Type": "AwsEcrContainerImage",
                "Id": f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/payments/{DIGEST}",
                "Region": REGION,
                "Details": {
                    "AwsEcrContainerImage": {
                        "RegistryId": ACCOUNT,
                        "RepositoryName": "payments",
                        "ImageDigest": DIGEST,
                        "ImageTags": ["1.4.2"],
                    }
                },
            }
        ],
        "Vulnerabilities": [
            {
                "Id": "CVE-2099-0201",
                "VulnerablePackages": [{"Name": "requests", "Version": "2.0.0", "FixedInVersion": "2.31.0"}],
                "Cvss": [
                    {"Version": "3.1", "BaseScore": 7.5, "BaseVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
                ],
            }
        ],
    }


def _asff_control_on_ecs_service(compliance="FAILED"):
    return {
        "SchemaVersion": "2018-10-08",
        "Id": f"arn:aws:securityhub:{REGION}:{ACCOUNT}:security-control/ECS.2/finding/xyz",
        "ProductName": "Security Hub",
        "AwsAccountId": ACCOUNT,
        "Region": REGION,
        "Title": "ECS services should not have public IP addresses assigned to them automatically",
        "Severity": {"Label": "HIGH"},
        "Compliance": {"Status": compliance, "SecurityControlId": "ECS.2"},
        "RecordState": "ACTIVE",
        "Workflow": {"Status": "NEW"},
        "Resources": [{"Type": "AwsEcsService", "Id": f"arn:aws:ecs:{REGION}:{ACCOUNT}:service/prod/payments-api"}],
    }


def _guardduty_ecs(archived=False):
    """EventBridge 'GuardDuty Finding' event (camelCase detail)."""
    return {
        "version": "0",
        "source": "aws.guardduty",
        "detail-type": "GuardDuty Finding",
        "detail": {
            "schemaVersion": "2.0",
            "accountId": ACCOUNT,
            "region": REGION,
            "id": "gd-1",
            "arn": f"arn:aws:guardduty:{REGION}:{ACCOUNT}:detector/d/finding/gd-1",
            "type": "CryptoCurrency:Runtime/BitcoinTool.B",
            "severity": 8,
            "title": "Bitcoin-related process detected in task",
            "description": "A container in payments-api ran a crypto miner.",
            "resource": {
                "resourceType": "ECSCluster",
                "ecsClusterDetails": {
                    "name": "prod",
                    "arn": f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/prod",
                    "taskDetails": {
                        "arn": f"arn:aws:ecs:{REGION}:{ACCOUNT}:task/prod/0f1",
                        "group": "service:payments-api",
                    },
                },
            },
            "service": {"archived": archived, "count": 3},
        },
    }


def _inspector_ec2():
    return {
        "findings": [
            {
                "findingArn": f"arn:aws:inspector2:{REGION}:{ACCOUNT}:finding/ec2-1",
                "awsAccountId": ACCOUNT,
                "type": "PACKAGE_VULNERABILITY",
                "severity": "CRITICAL",
                "status": "ACTIVE",
                "title": "CVE-2099-0301 - openssl",
                "description": "openssl bug",
                "resources": [
                    {
                        "type": "AWS_EC2_INSTANCE",
                        "id": "i-0abc",
                        "region": REGION,
                        "details": {"awsEc2Instance": {"ipV4Addresses": ["172.31.0.10"], "platform": "AMAZON_LINUX_2"}},
                    }
                ],
                "packageVulnerabilityDetails": {
                    "vulnerabilityId": "CVE-2099-0301",
                    "vulnerablePackages": [{"name": "openssl", "version": "1.0.2k", "fixedInVersion": "1.0.2zk"}],
                    "cvss": [{"baseScore": 9.8, "scoringVector": "CVSS:3.1/AV:N", "version": "3.1"}],
                },
            }
        ]
    }


def _ecr_basic():
    return {
        "registryId": ACCOUNT,
        "repositoryName": "payments",
        "imageId": {"imageDigest": DIGEST, "imageTag": "1.4.2"},
        "imageScanStatus": {"status": "COMPLETE"},
        "imageScanFindings": {
            "findings": [
                {
                    "name": "CVE-2099-0202",
                    "severity": "MEDIUM",
                    "uri": "https://example.invalid/CVE-2099-0202",
                    "attributes": [
                        {"key": "package_name", "value": "zlib"},
                        {"key": "package_version", "value": "1.2.11"},
                        {"key": "CVSS3_SCORE", "value": "5.3"},
                    ],
                }
            ]
        },
    }


@pytest.fixture()
def teams(app, user_factory, admin_user):
    with app.app_context():
        team_a = Team(name="Alpha", slug="alpha", is_default=False)
        team_b = Team(name="Bravo", slug="bravo", is_default=False)
        db.session.add_all([team_a, team_b])
        db.session.commit()
        ids = {"a": team_a.id, "b": team_b.id}
    analyst_a = user_factory(role="Analyst")
    analyst_b = user_factory(role="Analyst")
    with app.app_context():
        for user, team in ((analyst_a, ids["a"]), (analyst_b, ids["b"]), (admin_user, ids["a"])):
            UserTeam.query.filter_by(user_id=user.id).delete()
            db.session.add(UserTeam(user_id=user.id, team_id=team, is_default=True))
        db.session.commit()
    ids.update(analyst_a=analyst_a, analyst_b=analyst_b, admin=admin_user)
    return ids


def _import(client, headers, scanner, data, name="scan", **form):
    resp = client.post(
        f"/api/imports/{scanner}",
        data={"file": (io.BytesIO(data), name), **{k: str(v) for k, v in form.items()}},
        content_type="multipart/form-data",
        headers=headers,
    )
    assert resp.status_code == 202, resp.get_json()
    return resp.get_json()


# --- parsers ---------------------------------------------------------------


def test_nessus_parser_reports_hosts_and_expands_cves():
    items = list(parse_nessus(NESSUS))
    assert [i.cve_id for i in items] == ["CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"]  # informational dropped
    web = items[0].asset
    assert web.fqdn == "Web-01.corp.example" and web.ip_addresses == ("10.0.0.5",)
    assert web.operating_system == "Ubuntu 22.04"
    assert items[0].location == "tcp/443"
    assert items[2].asset.hostname == "db-01"


def test_qualys_parser_reports_host_and_expands_cves():
    items = list(parse_qualys_csv(QUALYS))
    assert [i.cve_id for i in items] == ["CVE-2099-0101", "CVE-2099-0102", "CVE-2099-0103"]
    assert items[0].asset.fqdn == "app-01.corp.example"
    assert items[0].location == "tcp/3389"
    assert items[2].state == "resolved"


def test_trivy_ecr_image_and_aws_parsers_agree_on_identity():
    trivy = list(_parse_trivy(TRIVY_ECR))[0]
    hub = list(parse_securityhub({"Findings": [_asff_inspector_ecr()]}))[0]
    ecr = list(parse_ecr_scan(_ecr_basic()))[0]
    expected = f"ecr:{ACCOUNT}/payments@{DIGEST}"
    assert trivy.asset.identifier == hub.asset.identifier == ecr.asset.identifier == expected
    assert trivy.asset.system_type == "image" and trivy.asset.cloud_provider == "aws"
    assert (trivy.package_name, trivy.installed_version, trivy.fixed_version) == ("requests", "2.0.0", "2.31.0")
    assert hub.cvss_score == 7.5 and hub.fixed_version == "2.31.0"
    assert ecr.package_name == "zlib" and ecr.cvss_score == 5.3


def test_guardduty_ecs_task_is_recorded_on_its_service():
    item = list(parse_guardduty(_guardduty_ecs()))[0]
    assert item.cve_id is None
    assert item.title == "GuardDuty: CryptoCurrency:Runtime/BitcoinTool.B"
    assert item.severity == "High"
    assert item.asset.system_type == "service"
    assert item.asset.identifier == f"arn:aws:ecs:{REGION}:{ACCOUNT}:service/prod/payments-api"
    assert "crypto miner" in item.details
    assert item.location == "task 0f1"


def test_securityhub_suppressed_skipped_and_passed_resolves():
    suppressed = _asff_control_on_ecs_service()
    suppressed["Workflow"] = {"Status": "SUPPRESSED"}
    assert list(parse_securityhub([suppressed])) == []
    passed = list(parse_securityhub(_asff_control_on_ecs_service("PASSED")))
    assert passed[0].state == "resolved"
    assert passed[0].title.startswith("ECS.2: ")


def test_inspector_ec2_instance_gets_an_arn_identity():
    item = list(parse_inspector(_inspector_ec2()))[0]
    assert item.asset.identifier == f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-0abc"
    assert item.asset.ip_addresses == ("172.31.0.10",)
    assert item.severity == "Critical" and item.fixed_version == "1.0.2zk"


# --- import → systems and findings ----------------------------------------


def test_nessus_import_creates_systems_and_findings_in_team(app, client, auth_header, teams):
    body = _import(client, auth_header(teams["analyst_a"]), "nessus", NESSUS, "weekly.nessus")
    assert body["vulnerabilities_ingested"] == 3
    assert body["systems_created"] == 2 and body["findings_created"] == 3
    with app.app_context():
        web = System.query.filter_by(identifier="web-01.corp.example").one()
        assert web.team_id == teams["a"] and web.ip_addresses == ["10.0.0.5"]
        assert web.last_seen_at is not None
        findings = Finding.query.filter_by(system_id=web.id).all()
        assert {f.vulnerability.cve_id for f in findings} == {"CVE-2099-0001", "CVE-2099-0002"}
        f = findings[0]
        assert f.team_id == teams["a"] and f.status == "Open" and f.sla_due_at is not None
        assert f.location == "tcp/443" and f.source == "scanner:nessus"
        assert FindingObservation.query.filter_by(finding_id=f.id).count() == 1
        assert AuditLog.query.filter_by(action="system.create").count() == 2


def test_rescan_matches_updates_resolves_missing_and_reopens(app, client, auth_header, teams):
    h = auth_header(teams["analyst_a"])
    _import(client, h, "nessus", NESSUS)
    body = _import(client, h, "nessus", NESSUS_RESCAN, resolve_missing="true")
    assert body["systems_created"] == 0 and body["systems_matched"] == 1
    assert body["findings_updated"] == 1 and body["findings_resolved"] == 1
    with app.app_context():
        gone = Finding.query.join(Vulnerability).filter(Vulnerability.cve_id == "CVE-2099-0002").one()
        assert gone.status == "Resolved" and gone.resolved_at is not None
        # db-01 was not in the rescan, so its finding is untouched.
        db_finding = Finding.query.join(Vulnerability).filter(Vulnerability.cve_id == "CVE-2099-0003").one()
        assert db_finding.status == "Open"
        assert AuditLog.query.filter_by(action="finding.auto_resolved").count() == 1

    body = _import(client, h, "nessus", NESSUS)
    assert body["findings_reopened"] == 1
    with app.app_context():
        back = Finding.query.join(Vulnerability).filter(Vulnerability.cve_id == "CVE-2099-0002").one()
        assert back.status == "Open" and back.resolved_at is None
        assert AuditLog.query.filter_by(action="finding.reopened").count() == 1


def test_closed_and_accepted_findings_are_left_alone(app, client, auth_header, teams):
    h = auth_header(teams["analyst_a"])
    _import(client, h, "nessus", NESSUS)
    with app.app_context():
        f1 = Finding.query.join(Vulnerability).filter(Vulnerability.cve_id == "CVE-2099-0001").one()
        f2 = Finding.query.join(Vulnerability).filter(Vulnerability.cve_id == "CVE-2099-0002").one()
        f1.status = "Closed"
        f2.risk_accepted = True
        db.session.commit()
        ids = (f1.id, f2.id)
    body = _import(client, h, "nessus", NESSUS_RESCAN, resolve_missing="1")
    assert body["findings_reopened"] == 0 and body["findings_resolved"] == 0
    with app.app_context():
        assert db.session.get(Finding, ids[0]).status == "Closed"
        assert db.session.get(Finding, ids[1]).status == "Open"


def test_same_host_in_two_teams_is_two_systems(app, client, auth_header, teams):
    _import(client, auth_header(teams["analyst_a"]), "nessus", NESSUS)
    body = _import(client, auth_header(teams["analyst_b"]), "nessus", NESSUS)
    assert body["systems_created"] == 2
    with app.app_context():
        assert System.query.filter_by(identifier="web-01.corp.example").count() == 2
        assert {f.team_id for f in Finding.query.all()} == {teams["a"], teams["b"]}


def test_import_to_target_system_and_team_check(app, client, auth_header, teams):
    with app.app_context():
        target = System(name="appliance", system_type="other", identifier="appliance", team_id=teams["a"])
        other = System(name="theirs", system_type="other", identifier="theirs", team_id=teams["b"])
        db.session.add_all([target, other])
        db.session.commit()
        target_id, other_id = target.id, other.id
    h = auth_header(teams["analyst_a"])
    body = _import(client, h, "nessus", NESSUS, system_id=target_id)
    assert body["systems_created"] == 0 and body["findings_created"] == 3
    with app.app_context():
        assert Finding.query.filter_by(system_id=target_id).count() == 3
    resp = client.post(
        "/api/imports/nessus",
        data={"file": (io.BytesIO(NESSUS), "x"), "system_id": str(other_id)},
        content_type="multipart/form-data",
        headers=h,
    )
    assert resp.status_code == 404


def test_import_without_a_team_records_vulnerabilities_only(app, client, auth_header, user_factory):
    loner = user_factory(role="Analyst")
    with app.app_context():
        UserTeam.query.filter_by(user_id=loner.id).delete()
        db.session.commit()
    body = _import(client, auth_header(loner), "nessus", NESSUS)
    assert body["vulnerabilities_ingested"] == 3
    assert body["findings_created"] == 0 and body["results_without_system"] == 3


def test_qualys_fixed_row_resolves_an_existing_finding_only(app, client, auth_header, teams):
    h = auth_header(teams["analyst_a"])
    body = _import(client, h, "qualys", QUALYS, "q.csv")
    # The Fixed row neither creates a vulnerability nor a finding.
    assert body["findings_created"] == 2 and body["findings_resolved"] == 0
    with app.app_context():
        assert Vulnerability.query.filter_by(cve_id="CVE-2099-0103").count() == 0
    active = QUALYS.replace(b"445,tcp,Fixed", b"445,tcp,Active")
    _import(client, h, "qualys", active, "q2.csv")
    body = _import(client, h, "qualys", QUALYS, "q3.csv")
    assert body["findings_resolved"] == 1


# --- AWS ---------------------------------------------------------------------


def test_ecr_image_from_trivy_inspector_and_basic_scan_is_one_system(app, client, auth_header, teams):
    h = auth_header(teams["analyst_a"])
    _import(client, h, "trivy", json.dumps(TRIVY_ECR).encode(), "trivy.json")
    body = _import(client, h, "aws_securityhub", json.dumps({"Findings": [_asff_inspector_ecr()]}).encode(), "hub.json")
    assert body["systems_matched"] == 1 and body["systems_created"] == 0
    assert body["findings_updated"] == 1  # same CVE on the same image
    body = _import(client, h, "aws_ecr", json.dumps(_ecr_basic()).encode(), "ecr.json")
    assert body["systems_matched"] == 1 and body["findings_created"] == 1
    with app.app_context():
        image = System.query.filter_by(system_type="image").one()
        assert image.cloud_provider == "aws" and image.cloud_account_id == ACCOUNT
        assert image.cloud_resource_type == "AwsEcrContainerImage"
        assert image.cloud_region == REGION
        assert Finding.query.filter_by(system_id=image.id).count() == 2


def test_guardduty_findings_on_ecs_service_and_archive_resolves(app, client, auth_header, teams):
    h = auth_header(teams["analyst_a"])
    body = _import(client, h, "aws_guardduty", json.dumps(_guardduty_ecs()).encode(), "gd.json")
    assert body["systems_created"] == 1 and body["findings_created"] == 1
    body = _import(client, h, "aws_guardduty", json.dumps(_guardduty_ecs()).encode(), "gd.json")
    assert body["findings_updated"] == 1
    with app.app_context():
        service = System.query.one()
        assert service.system_type == "service" and service.cloud_resource_type == "AwsEcsService"
        assert service.cloud_resource_id.endswith(":service/prod/payments-api")
        finding = Finding.query.one()
        assert finding.vulnerability.cve_id is None
        assert finding.vulnerability.team_id == teams["a"]  # CVE-less advisories are team records
        assert finding.effective_severity == "High"
        assert "crypto miner" in finding.details
    body = _import(client, h, "aws_guardduty", json.dumps(_guardduty_ecs(archived=True)).encode(), "gd.json")
    assert body["findings_resolved"] == 1
    with app.app_context():
        assert Finding.query.one().status == "Resolved"
        assert AuditLog.query.filter_by(action="finding.resolved_at_source").count() == 1


def test_securityhub_control_and_inspector_ec2(app, client, auth_header, teams):
    h = auth_header(teams["analyst_a"])
    body = _import(client, h, "aws_securityhub", json.dumps(_asff_control_on_ecs_service()).encode(), "hub.json")
    assert body["findings_created"] == 1
    body = _import(client, h, "aws_inspector", json.dumps(_inspector_ec2()).encode(), "insp.json")
    assert body["findings_created"] == 1
    with app.app_context():
        vm = System.query.filter_by(system_type="vm").one()
        assert vm.identifier == f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/i-0abc"
        assert vm.ip_addresses == ["172.31.0.10"]
        f = Finding.query.filter_by(system_id=vm.id).one()
        assert (f.package_name, f.fixed_version) == ("openssl", "1.0.2zk")
    body = _import(
        client, h, "aws_securityhub", json.dumps(_asff_control_on_ecs_service("PASSED")).encode(), "hub.json"
    )
    assert body["findings_resolved"] == 1


def test_bad_aws_payload_is_422(client, auth_header, teams):
    resp = client.post(
        "/api/imports/aws_guardduty",
        data={"file": (io.BytesIO(b'{"nothing": 1}'), "x.json")},
        content_type="multipart/form-data",
        headers=auth_header(teams["analyst_a"]),
    )
    assert resp.status_code == 422


# --- webhooks ---------------------------------------------------------------


def _endpoint(client, headers, source_type, **extra):
    resp = client.post(
        "/api/webhooks", json={"name": f"wh-{source_type}", "source_type": source_type, **extra}, headers=headers
    )
    assert resp.status_code == 201, resp.get_json()
    return resp.get_json()


def _deliver(client, endpoint, payload):
    body = json.dumps(payload).encode()
    resp = client.post(
        f"/api/webhooks/ingest/{endpoint['id']}", data=body, headers=_signed_headers(endpoint["secret"], body)
    )
    assert resp.status_code == 202, resp.get_json()
    return resp.get_json()


def test_guardduty_eventbridge_webhook_creates_finding_in_endpoint_team(app, client, auth_header, teams):
    admin = auth_header(teams["admin"])
    ep = _endpoint(client, admin, "aws_guardduty", team_id=teams["b"])
    body = _deliver(client, ep, _guardduty_ecs())
    assert body["findings_created"] == 1
    with app.app_context():
        assert System.query.one().team_id == teams["b"]
        assert Finding.query.one().source == "webhook:aws_guardduty"


def test_generic_webhook_with_system_object(app, client, auth_header, teams):
    admin = auth_header(teams["admin"])
    ep = _endpoint(client, admin, "generic", team_id=teams["a"])
    body = _deliver(
        client,
        ep,
        {
            "system": {"name": "edge-proxy", "type": "vm", "hostname": "edge-1", "ip": "10.9.9.9"},
            "vulnerabilities": [
                {
                    "cve_id": "CVE-2099-0401",
                    "title": "proxy bug",
                    "severity": "High",
                    "package": "envoy",
                    "installed_version": "1.0",
                    "fixed_version": "1.1",
                }
            ],
        },
    )
    assert body["systems_created"] == 1 and body["findings_created"] == 1
    with app.app_context():
        f = Finding.query.one()
        assert f.system.identifier == "edge-1" and f.package_name == "envoy"


def test_webhook_target_system_must_be_in_endpoint_team(app, client, auth_header, teams):
    admin = auth_header(teams["admin"])
    with app.app_context():
        mine = System(name="mine", system_type="host", identifier="mine", team_id=teams["a"])
        theirs = System(name="theirs", system_type="host", identifier="theirs", team_id=teams["b"])
        db.session.add_all([mine, theirs])
        db.session.commit()
        mine_id, theirs_id = mine.id, theirs.id
    resp = client.post(
        "/api/webhooks",
        json={"name": "x", "source_type": "github", "team_id": teams["a"], "system_id": theirs_id},
        headers=admin,
    )
    assert resp.status_code == 400
    ep = _endpoint(client, admin, "github", team_id=teams["a"], system_id=mine_id)
    assert ep["system_id"] == mine_id
    body = _deliver(
        client,
        ep,
        {"alert": {"security_advisory": {"cve_id": "CVE-2099-0501", "summary": "dep bug", "severity": "high"}}},
    )
    assert body["findings_created"] == 1
    with app.app_context():
        assert Finding.query.one().system_id == mine_id
    resp = client.patch(f"/api/webhooks/{ep['id']}", json={"system_id": theirs_id}, headers=admin)
    assert resp.status_code == 400


def test_webhooks_no_longer_offer_unparseable_sources(client, auth_header, teams):
    resp = client.post(
        "/api/webhooks", json={"name": "n", "source_type": "nessus"}, headers=auth_header(teams["admin"])
    )
    assert resp.status_code == 400


def test_systems_api_exposes_and_filters_cloud_fields(app, client, auth_header, teams):
    h = auth_header(teams["analyst_a"])
    _import(client, h, "aws_guardduty", json.dumps(_guardduty_ecs()).encode(), "gd.json")
    _import(client, h, "nessus", NESSUS)
    resp = client.get(f"/api/systems?cloud_provider=aws&cloud_account_id={ACCOUNT}", headers=h)
    items = resp.get_json()["items"]
    assert len(items) == 1
    assert items[0]["cloud_resource_type"] == "AwsEcsService" and items[0]["cloud_region"] == REGION
    resp = client.post(
        "/api/systems",
        json={
            "name": "bucket",
            "system_type": "cloud_resource",
            "cloud_provider": "aws",
            "cloud_resource_id": "arn:aws:s3:::logs",
        },
        headers=h,
    )
    assert resp.status_code == 201 and resp.get_json()["cloud_resource_id"] == "arn:aws:s3:::logs"


# --- EventBridge-friendly webhook auth (static key) -------------------------


def _eventbridge(event, *, hours_old=0):
    from datetime import datetime, timedelta

    event = dict(event)
    event["time"] = (datetime.now(UTC) - timedelta(hours=hours_old)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return event


def test_api_key_endpoint_accepts_static_key_and_refuses_stale_events(app, client, auth_header, teams):
    admin = auth_header(teams["admin"])
    ep = _endpoint(client, admin, "aws_guardduty", team_id=teams["a"], auth_mode="api_key")
    assert ep["auth_mode"] == "api_key" and ep["signing"]["mode"] == "api_key"
    url = f"/api/webhooks/ingest/{ep['id']}"
    fresh = json.dumps(_eventbridge(_guardduty_ecs())).encode()

    # Neither a signature nor a missing/wrong key gets in.
    assert client.post(url, data=fresh, headers=_signed_headers(ep["secret"], fresh)).status_code == 401
    assert (
        client.post(
            url, data=fresh, headers={"Content-Type": "application/json", "X-UVT-Webhook-Key": ep["secret"] + "x"}
        ).status_code
        == 401
    )

    resp = client.post(url, data=fresh, headers={"Content-Type": "application/json", "X-UVT-Webhook-Key": ep["secret"]})
    assert resp.status_code == 202, resp.get_json()
    assert resp.get_json()["findings_created"] == 1
    resp = client.post(
        url, data=fresh, headers={"Content-Type": "application/json", "Authorization": f"Bearer {ep['secret']}"}
    )
    assert resp.status_code == 202 and resp.get_json()["findings_updated"] == 1

    stale = json.dumps(_eventbridge(_guardduty_ecs(), hours_old=25)).encode()
    resp = client.post(url, data=stale, headers={"Content-Type": "application/json", "X-UVT-Webhook-Key": ep["secret"]})
    assert resp.status_code == 401 and "old" in resp.get_json()["error"]


def test_hmac_endpoint_ignores_static_key_and_mode_is_editable(client, auth_header, teams):
    admin = auth_header(teams["admin"])
    ep = _endpoint(client, admin, "aws_guardduty", team_id=teams["a"])
    assert ep["auth_mode"] == "hmac"
    body = json.dumps(_eventbridge(_guardduty_ecs())).encode()
    url = f"/api/webhooks/ingest/{ep['id']}"
    resp = client.post(url, data=body, headers={"Content-Type": "application/json", "X-UVT-Webhook-Key": ep["secret"]})
    assert resp.status_code == 401
    assert client.patch(f"/api/webhooks/{ep['id']}", json={"auth_mode": "nope"}, headers=admin).status_code == 400
    assert (
        client.patch(f"/api/webhooks/{ep['id']}", json={"auth_mode": "api_key"}, headers=admin).get_json()["auth_mode"]
        == "api_key"
    )
    resp = client.post(url, data=body, headers={"Content-Type": "application/json", "X-UVT-Webhook-Key": ep["secret"]})
    assert resp.status_code == 202


def test_ecr_scan_event_explains_itself(client, auth_header, teams):
    admin = auth_header(teams["admin"])
    ep = _endpoint(client, admin, "aws_ecr", team_id=teams["a"], auth_mode="api_key")
    event = _eventbridge(
        {"detail-type": "ECR Image Scan", "source": "aws.ecr", "detail": {"finding-severity-counts": {"HIGH": 2}}}
    )
    resp = client.post(
        f"/api/webhooks/ingest/{ep['id']}",
        data=json.dumps(event).encode(),
        headers={"Content-Type": "application/json", "X-UVT-Webhook-Key": ep["secret"]},
    )
    assert resp.status_code == 422 and "severity counts" in resp.get_json()["error"]


def test_finding_detail_lists_sightings_and_activity(app, client, auth_header, teams):
    h = auth_header(teams["analyst_a"])
    _import(client, h, "nessus", NESSUS, "weekly.nessus")
    _import(client, h, "nessus", NESSUS_RESCAN, "rescan.nessus", resolve_missing="true")
    _import(client, h, "nessus", NESSUS, "again.nessus")
    with app.app_context():
        fid = Finding.query.join(Vulnerability).filter(Vulnerability.cve_id == "CVE-2099-0002").one().id
    detail = client.get(f"/api/findings/{fid}", headers=h).get_json()
    assert detail["observation_count"] == 2
    assert detail["observations"][0]["source_ref"] == "nessus-plugin:1001"
    activity = client.get(f"/api/findings/{fid}/activity", headers=h).get_json()
    assert [a["action"] for a in activity] == ["finding.reopened", "finding.auto_resolved", "finding.create"]
    # Another team cannot read it.
    assert client.get(f"/api/findings/{fid}/activity", headers=auth_header(teams["analyst_b"])).status_code == 404


def test_complete_clean_target_preview_then_commit(client, admin_user, auth_header):
    h = auth_header(admin_user)
    _import(client, h, "trivy", json.dumps(TRIVY_ECR).encode())
    f = Finding.query.one()
    fid, sid = f.id, f.system_id
    empty = b'{"Results":[]}'
    _import(client, h, "trivy", empty, system_id=sid)
    _import(client, h, "trivy", empty, resolve_missing=True)  # no target or asset
    assert Finding.query.one().status == "Open"
    audits = AuditLog.query.filter_by(action="scanner_import").count()

    def preview(data):
        return client.post(
            "/api/imports/trivy",
            headers=h,
            data={
                "file": (io.BytesIO(data), "scan.json"),
                "system_id": str(sid),
                "resolve_missing": "true",
                "preview": "true",
            },
        )

    assert preview(b'{"Results":[{"Vulnerabilities":"broken"}]}').status_code == 422
    response = preview(empty)
    assert response.status_code == 200
    assert response.json["resolved_finding_ids"] == [fid]
    assert response.json["systems_covered"] == response.json["evidence_retired"] == 1
    assert AuditLog.query.filter_by(action="scanner_import").count() == audits
    assert Finding.query.one().status == "Open" and len(Finding.query.one().evidence) == 1
    stale = client.post(
        "/api/imports/trivy",
        headers=h,
        data={
            "file": (io.BytesIO(empty), "scan.json"),
            "system_id": str(sid),
            "resolve_missing": "true",
            "preview_revision": "different",
        },
    )
    assert stale.status_code == 409 and Finding.query.one().status == "Open"
    result = _import(
        client,
        h,
        "trivy",
        empty,
        system_id=sid,
        resolve_missing=True,
        preview_revision=response.json["preview_revision"],
    )
    assert result["findings_resolved"] == 1
    assert Finding.query.one().status == "Resolved"
    assert not Finding.query.one().evidence
    assert _import(client, h, "trivy", empty, system_id=sid, resolve_missing=True)["findings_resolved"] == 0


def test_clean_named_hosts_only_retire_the_covered_source(client, admin_user, auth_header):
    h = auth_header(admin_user)
    _import(client, h, "nessus", NESSUS)
    clean = b'<NessusClientData_v2><Report><ReportHost name="db-01"/></Report></NessusClientData_v2>'
    assert _import(client, h, "nessus", clean, resolve_missing=True)["findings_resolved"] == 1
    assert Finding.query.filter_by(status="Open").count() == 2
    assert Finding.query.filter_by(status="Resolved").one().system.identifier == "db-01"


def test_multiple_packages_partial_full_and_cross_source_resolution(client, admin_user, auth_header):
    h = auth_header(admin_user)

    def scan(*packages, full=False):
        doc = {
            "ArtifactName": "example:current",
            "Results": [
                {
                    "Target": path,
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2099-0555",
                            "PkgName": name,
                            "InstalledVersion": "1.0",
                            "FixedVersion": "2.0",
                        }
                    ],
                }
                for path, name in packages
            ],
        }
        return _import(client, h, "trivy", json.dumps(doc).encode(), resolve_missing=full)

    a, b, c = ("one", "alpha"), ("two", "alpha"), ("one", "beta")
    scan(a, b, c)
    scan(c)
    f = Finding.query.one()
    sid, fid = f.system_id, f.id
    data = client.get(f"/api/findings/{fid}", headers=h).json
    assert {(e["location"], e["package_name"]) for e in data["active_evidence"]} == {a, b, c}
    assert client.get("/api/findings?search=alpha", headers=h).json["total"] == 1
    assert scan(a, c, full=True)["evidence_retired"] == 1
    qualys = b"Title,QID,CVE ID,Port,Protocol,Status\nTest,111,CVE-2099-0555,443,tcp,Active\n"
    _import(client, h, "qualys", qualys, system_id=sid)
    scan(c)
    fixed = qualys.replace(b"Active", b"Fixed")
    result = _import(client, h, "qualys", fixed, system_id=sid)
    assert result["findings_resolved"] == 0 and result["evidence_retired"] == 1
    assert len(Finding.query.one().evidence) == 2
    _import(client, h, "qualys", qualys, system_id=sid)
    assert scan(full=True)["findings_resolved"] == 0
    f = Finding.query.one()
    assert f.status == "Open" and f.source == "scanner:qualys" and f.package_name is None
    assert len(f.evidence) == 1 and f.location == "tcp/443"
    assert _import(client, h, "qualys", fixed, system_id=sid)["findings_resolved"] == 1
    assert scan(b)["findings_reopened"] == 1
    assert len(Finding.query.one().evidence) == 1


def test_incomplete_full_scan_rolls_back_every_row(client, admin_user, auth_header):
    h = auth_header(admin_user)
    _import(client, h, "nessus", NESSUS)
    broken = (
        NESSUS.replace(b"web-01", b"new-host")
        .replace(b"Web-01", b"new-host")
        .replace(b'pluginName="PostgreSQL RCE"', b"")
    )
    response = client.post(
        "/api/imports/nessus",
        headers=h,
        data={
            "file": (io.BytesIO(broken), "broken.nessus"),
            "resolve_missing": "true",
        },
    )
    assert response.status_code == 422
    assert System.query.count() == 2 and Finding.query.filter_by(status="Open").count() == 3
    assert FindingObservation.query.count() == 3


def test_aws_imports_preserve_every_package():
    hub = _asff_inspector_ecr()
    hub["Vulnerabilities"][0]["VulnerablePackages"].append({"Name": "second", "FilePath": "two"})
    assert {r.package_name for r in parse_securityhub(hub)} == {"requests", "second"}
    inspector = _inspector_ec2()
    inspector["findings"][0]["packageVulnerabilityDetails"]["vulnerablePackages"].append({"name": "second"})
    assert {r.package_name for r in parse_inspector(inspector)} == {"openssl", "second"}


def test_ecr_incomplete_then_clean_rescan(client, admin_user, auth_header):
    h = auth_header(admin_user)
    doc = _ecr_basic()
    _import(client, h, "aws_ecr", json.dumps(doc).encode())
    doc["imageScanFindings"]["findings"] = []
    for extra in ({"nextToken": "another-page"}, {"imageScanStatus": {"status": "IN_PROGRESS"}}):
        resp = client.post(
            "/api/imports/aws_ecr",
            headers=h,
            data={"file": (io.BytesIO(json.dumps(doc | extra).encode()), "ecr.json"), "resolve_missing": "true"},
        )
        assert resp.status_code == 422
        assert Finding.query.one().status == "Open"
    counts = _import(client, h, "aws_ecr", json.dumps(doc).encode(), resolve_missing=True)
    assert counts["findings_resolved"] == 1


def test_import_history_and_merged_identifiers(client, auth_header, teams):
    a, b = auth_header(teams["analyst_a"]), auth_header(teams["analyst_b"])
    _import(client, a, "nessus", NESSUS, "weekly.nessus")
    history = client.get("/api/imports/history", headers=a).get_json()
    assert history["total"] == 1
    assert history["items"][0]["result"]["filename"] == "weekly.nessus"
    assert client.get("/api/imports/history", headers=b).get_json()["total"] == 0
    source = System.query.filter_by(identifier="web-01.corp.example").one()
    source_id = source.id
    finding_ids = {f.id for f in source.findings}
    target = client.post("/api/systems", json={"name": "primary", "hostname": "primary"}, headers=a).get_json()["id"]
    url = f"/api/systems/{source_id}/merge"
    assert client.post(url, json={"target_id": target}, headers=b).status_code == 404
    response = client.post(url, json={"target_id": target}, headers=a)
    assert response.status_code == 200, response.get_json()
    assert sorted(response.get_json()["ip_addresses"]) == ["10.0.0.5"]
    assert client.get(f"/api/systems/{source_id}", headers=a).status_code == 404
    assert _import(client, a, "nessus", NESSUS)["systems_created"] == 0
    db.session.expire_all()
    assert {f.id for f in Finding.query.filter_by(system_id=target)} == finding_ids
    assert all(len(db.session.get(Finding, id_).evidence) == 1 for id_ in finding_ids)
    assert (
        client.post("/api/systems", json={"name": "dup", "hostname": "web-01.corp.example"}, headers=a).status_code
        == 409
    )
