"""Demo data for trying UVT out: ``flask seed-demo`` (v4.17.0).

Everything lives in two teams of its own, "Demo: Payments" and "Demo:
Platform", so it never mixes with real records and ``--remove`` can take it
all away again:

* people (sign-in disabled, so nobody can log in as them);
* apps with versions, and which versions each vulnerability affects;
* systems (hosts, VMs, containers, ECR images, ECS services, an EC2 instance,
  a Lambda function) and the app versions they run, some of them upgraded
  along the way;
* findings: those implied by what the systems run, made by the same code that
  makes them for real (so the nightly sync leaves them alone), and scanner
  findings (Nessus, Trivy, Amazon Inspector) with statuses, assignees, comments,
  severity overrides and risk acceptances spread over the last six months, so
  the dashboard trends, SLA states, MTTR and the PDF charts all have something
  to show.

The vulnerabilities are real CVEs with their published CVSS, CWE and CISA KEV
facts. A CVE already in the catalog is used as it is; one the seeder adds is
marked with a ``uvt-demo`` source row (its EPSS score is approximate until the
EPSS job refreshes it) and is removed again with the demo unless something
outside the demo uses it by then.

The AWS account ids are the example ids from the AWS documentation, and every
hostname and email is under example.com.
"""

from __future__ import annotations

import random
import secrets
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal

from sqlalchemy import func

from ..auth import hash_password
from ..database import db
from ..models import (
    AuditLog,
    Finding,
    FindingComment,
    FindingEvidence,
    FindingObservation,
    Product,
    ProductOwner,
    ProductVersion,
    System,
    SystemDeployment,
    Team,
    User,
    UserTeam,
    Vulnerability,
    VulnerabilitySource,
    VulnerabilityVersion,
)
from .audit import log_audit_event
from .deployment_findings import is_deployment_source, sync_deployment_findings, systems_running
from .findings import resolve_finding_sla_days

DEMO_SOURCE = "uvt-demo"
# Team descriptions carry this, so a real team that happens to use one of the
# slugs is never treated as demo data.
DEMO_MARKER = "[uvt-demo]"


class DemoDataError(Exception):
    pass


TEAMS = (
    ("demo-payments", "Demo: Payments", "Checkout, payments API and the merchant portal."),
    ("demo-platform", "Demo: Platform", "Edge proxies, identity gateway and the event bus."),
)

# username, first, last, role, team slug (None: no team)
PEOPLE = (
    ("demo.priya", "Priya", "Raman", "Analyst", "demo-payments"),
    ("demo.marco", "Marco", "Bianchi", "Analyst", "demo-payments"),
    ("demo.lena", "Lena", "Fischer", "Analyst", "demo-payments"),
    ("demo.kwame", "Kwame", "Mensah", "Analyst", "demo-platform"),
    ("demo.sofia", "Sofia", "Alvarez", "Analyst", "demo-platform"),
    # Signs off risk acceptances, which takes an Admin.
    ("demo.morgan", "Morgan", "Lee", "Admin", None),
)


@dataclass(frozen=True)
class Cve:
    cve_id: str
    title: str
    severity: str
    cvss: str
    vector: str
    cwe: str | None
    published: str
    kev_added: str | None  # date CISA added it to KEV
    epss: str  # approximate
    package: str
    fixed: str


_FULL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_DOS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
_DOS_HARD = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H"
_LOW_INTEGRITY = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N"

# The tables below are kept one record to a line.
# fmt: off
CVES = (
    Cve("CVE-2021-44228", "Apache Log4j2 JNDI lookup remote code execution (Log4Shell)", "Critical", "10.0", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "CWE-917", "2021-12-10", "2021-12-10", "0.94400", "log4j-core", "2.15.0"),
    Cve("CVE-2021-45046", "Apache Log4j2 Thread Context lookup remote code execution", "Critical", "9.0", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", "CWE-917", "2021-12-14", "2023-05-01", "0.94000", "log4j-core", "2.16.0"),
    Cve("CVE-2022-22965", "Spring Framework data binding remote code execution (Spring4Shell)", "Critical", "9.8", _FULL, "CWE-94", "2022-04-01", "2022-04-04", "0.94300", "spring-beans", "5.3.18"),
    Cve("CVE-2022-42889", "Apache Commons Text variable interpolation code execution (Text4Shell)", "Critical", "9.8", _FULL, "CWE-94", "2022-10-13", None, "0.93000", "commons-text", "1.10.0"),
    Cve("CVE-2023-46604", "Apache ActiveMQ OpenWire deserialization remote code execution", "Critical", "9.8", _FULL, "CWE-502", "2023-10-27", "2023-11-02", "0.94200", "activemq-client", "5.18.3"),
    Cve("CVE-2023-38545", "curl SOCKS5 hostname heap buffer overflow", "Critical", "9.8", _FULL, "CWE-787", "2023-10-18", None, "0.20000", "curl", "8.4.0"),
    Cve("CVE-2019-10744", "lodash defaultsDeep prototype pollution", "Critical", "9.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H", "CWE-1321", "2019-07-26", None, "0.03000", "lodash", "4.17.12"),
    Cve("CVE-2024-24790", "Go net/netip misclassifies IPv4-mapped IPv6 addresses", "Critical", "9.8", _FULL, None, "2024-06-05", None, "0.00500", "stdlib", "1.22.4"),
    Cve("CVE-2023-44487", "HTTP/2 Rapid Reset denial of service", "High", "7.5", _DOS, "CWE-400", "2023-10-10", "2023-10-10", "0.94000", "nginx", "1.25.3"),
    Cve("CVE-2014-0160", "OpenSSL heartbeat out-of-bounds read (Heartbleed)", "High", "7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-125", "2014-04-07", "2022-05-04", "0.94400", "openssl", "1.0.1g"),
    Cve("CVE-2023-4863", "libwebp heap buffer overflow in lossless decoding", "High", "8.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "CWE-787", "2023-09-12", "2023-09-13", "0.90000", "libwebp", "1.3.2"),
    Cve("CVE-2024-6387", "OpenSSH sshd signal handler race condition (regreSSHion)", "High", "8.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-364", "2024-07-01", None, "0.40000", "openssh-server", "9.8p1"),
    Cve("CVE-2022-0778", "OpenSSL BN_mod_sqrt infinite loop on crafted certificates", "High", "7.5", _DOS, "CWE-835", "2022-03-15", None, "0.05000", "openssl", "1.1.1n"),
    Cve("CVE-2022-3602", "OpenSSL X.509 email address 4-byte buffer overflow", "High", "7.5", _DOS, "CWE-787", "2022-11-01", None, "0.20000", "openssl", "3.0.7"),
    Cve("CVE-2021-23337", "lodash template command injection", "High", "7.2", "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", "CWE-77", "2021-02-15", None, "0.01000", "lodash", "4.17.21"),
    Cve("CVE-2020-8203", "lodash zipObjectDeep prototype pollution", "High", "7.4", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", "CWE-1321", "2020-07-15", None, "0.01000", "lodash", "4.17.19"),
    Cve("CVE-2022-24999", "qs prototype pollution through crafted query strings", "High", "7.5", _DOS, "CWE-1321", "2022-11-26", None, "0.01000", "qs", "6.10.3"),
    Cve("CVE-2023-30861", "Flask session cookie cached by proxies without Vary: Cookie", "High", "7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-539", "2023-05-02", None, "0.00500", "flask", "2.2.5"),
    Cve("CVE-2023-49083", "cryptography NULL dereference loading PKCS7 certificates", "High", "7.5", _DOS, "CWE-476", "2023-11-29", None, "0.00500", "cryptography", "41.0.6"),
    Cve("CVE-2023-32681", "Requests leaks Proxy-Authorization headers to destination servers", "Medium", "6.1", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N", "CWE-200", "2023-05-26", None, "0.05000", "requests", "2.31.0"),
    Cve("CVE-2022-40897", "setuptools package_index regular expression denial of service", "Medium", "5.9", _DOS_HARD, "CWE-1333", "2022-12-23", None, "0.00500", "setuptools", "65.5.1"),
    Cve("CVE-2021-3449", "OpenSSL NULL dereference on renegotiation ClientHello", "Medium", "5.9", _DOS_HARD, "CWE-476", "2021-03-25", None, "0.05000", "openssl", "1.1.1k"),
    Cve("CVE-2023-38546", "curl cookie injection with none file", "Low", "3.7", _LOW_INTEGRITY, "CWE-73", "2023-10-18", None, "0.00500", "curl", "8.4.0"),
    Cve("CVE-2023-28322", "curl more POST-after-PUT confusion", "Low", "3.7", _LOW_INTEGRITY, None, "2023-05-26", None, "0.00500", "curl", "8.1.0"),
)

ADVISORY_KEY = "advisory:pan-logging"
# The Payments team's own advisory (no CVE), which stays inside that team.
ADVISORY = {
    "title": "Checkout Service logs full card numbers at DEBUG level",
    "description": (
        "With DEBUG logging enabled, the payment request logger writes the full primary account number. "
        "Found in an internal review; fixed in Checkout Service 3.6.0, which masks all but the last four digits."
    ),
    "severity": "High",
    "cwe_id": "CWE-532",
}

# app name, team, owner, description, ((version, released days ago), ...)
APPS = (
    ("Checkout Service", "demo-payments", "demo.priya", "Java/Spring checkout and order capture.", (("3.4.0", 300), ("3.5.0", 200), ("3.6.0", 45))),
    ("Payments API", "demo-payments", "demo.marco", "Python/Flask API in front of the card processor.", (("2.1.0", 240), ("2.2.0", 30))),
    ("Merchant Portal", "demo-payments", "demo.lena", "Node.js web portal for merchants.", (("5.0.0", 260), ("5.1.0", 70))),
    ("Identity Gateway", "demo-platform", "demo.kwame", "Go service issuing session tokens.", (("1.8.2", 180), ("1.9.0", 20))),
    ("Event Bus", "demo-platform", "demo.sofia", "ActiveMQ-based message broker.", (("0.9.0", 280), ("1.0.0", 50))),
    ("Edge Proxy", "demo-platform", "demo.kwame", "nginx-based TLS edge.", (("2.3.0", 220), ("2.4.0", 25))),
)

# app, version, CVE (or ADVISORY_KEY), fixed in, mitigation status, notes,
# days ago it was marked as affecting the version
APP_LINKS = (
    ("Checkout Service", "3.4.0", "CVE-2021-44228", "3.5.0", "In Progress", None, 150),
    ("Checkout Service", "3.4.0", "CVE-2021-45046", "3.6.0", "In Progress", None, 140),
    ("Checkout Service", "3.4.0", "CVE-2022-22965", "3.6.0", "Not Started", None, 100),
    ("Checkout Service", "3.5.0", "CVE-2021-45046", "3.6.0", "In Progress", None, 140),
    ("Checkout Service", "3.5.0", "CVE-2022-22965", "3.6.0", "Not Started", None, 100),
    ("Checkout Service", "3.5.0", "CVE-2022-42889", "3.6.0", "Not Started", None, 4),
    ("Checkout Service", "3.5.0", ADVISORY_KEY, "3.6.0", "In Progress", None, 10),
    ("Payments API", "2.1.0", "CVE-2023-30861", "2.2.0", "Not Started", None, 40),
    ("Payments API", "2.1.0", "CVE-2023-32681", "2.2.0", "Not Started", None, 40),
    ("Payments API", "2.2.0", "CVE-2023-49083", None, "In Progress", None, 12),
    ("Merchant Portal", "5.0.0", "CVE-2019-10744", "5.1.0", "Not Started", None, 80),
    ("Merchant Portal", "5.0.0", "CVE-2021-23337", "5.1.0", "Not Started", None, 80),
    ("Merchant Portal", "5.0.0", "CVE-2020-8203", "5.1.0", "Not Started", None, 75),
    ("Merchant Portal", "5.0.0", "CVE-2022-24999", "5.1.0", "Not Started", None, 72),
    ("Merchant Portal", "5.1.0", "CVE-2023-4863", None, "Not Started", "Thumbnails are generated with sharp.", 6),
    ("Identity Gateway", "1.8.2", "CVE-2024-24790", "1.9.0", "In Progress", None, 3),
    ("Identity Gateway", "1.8.2", "CVE-2023-44487", "1.9.0", "In Progress", None, 60),
    ("Event Bus", "0.9.0", "CVE-2023-46604", "1.0.0", "In Progress", None, 125),
    ("Edge Proxy", "2.3.0", "CVE-2023-44487", "2.4.0", "In Progress", None, 60),
    ("Edge Proxy", "2.3.0", "CVE-2022-3602", "2.4.0", "Not Started", None, 9),
    ("Edge Proxy", "2.4.0", "CVE-2023-4863", None, "Not Applicable", "The image filter module is not built in.", 20),
)

_AWS_PAY = {"cloud_provider": "aws", "cloud_account_id": "111122223333", "cloud_region": "us-east-1"}
_AWS_PLAT = {"cloud_provider": "aws", "cloud_account_id": "444455556666", "cloud_region": "eu-west-1"}


def _host(name, domain, ip, **extra):
    return {"hostname": name, "fqdn": f"{name}.{domain}.example.com", "ip_addresses": [ip], **extra}


def _ecr(aws, repo, tag, **extra):
    return {"image_ref": f"{aws['cloud_account_id']}.dkr.ecr.{aws['cloud_region']}.amazonaws.com/{repo}:{tag}", **aws, **extra}


def _arn(aws, resource_type, arn):
    return {"identifier": arn, "cloud_resource_type": resource_type, "cloud_resource_id": arn, **aws}


# name, team, type, environment, criticality, fields,
# runs: ((app, version, from days ago, until days ago or None), ...)
SYSTEMS = (
    ("pay-web-01", "demo-payments", "host", "production", "critical", _host("pay-web-01", "prod", "10.20.1.11"),
     (("Checkout Service", "3.4.0", 160, 140), ("Checkout Service", "3.5.0", 140, 40), ("Checkout Service", "3.6.0", 40, None))),
    ("pay-web-02", "demo-payments", "host", "production", "critical", _host("pay-web-02", "prod", "10.20.1.12"),
     (("Checkout Service", "3.5.0", 120, None),)),
    ("pay-web-03", "demo-payments", "host", "production", "critical",
     _host("pay-web-03", "prod", "10.20.1.13", description="Legacy checkout node, waiting on the 3.6.0 rollout."),
     (("Checkout Service", "3.4.0", 175, None),)),
    ("pay-web-04", "demo-payments", "host", "production", "critical", _host("pay-web-04", "prod", "10.20.1.14"),
     (("Checkout Service", "3.4.0", 130, 105), ("Checkout Service", "3.6.0", 105, None))),
    ("stg-checkout-01", "demo-payments", "host", "staging", "medium", _host("stg-checkout-01", "stg", "10.40.1.21"),
     (("Checkout Service", "3.6.0", 45, None),)),
    ("payments-api image", "demo-payments", "image", "production", "high",
     _ecr(_AWS_PAY, "payments-api", "2.2.0", cloud_resource_type="AwsEcrContainerImage"),
     (("Payments API", "2.1.0", 110, 28), ("Payments API", "2.2.0", 28, None))),
    ("payments-api ECS service", "demo-payments", "cloud_resource", "production", "critical",
     _arn(_AWS_PAY, "AwsEcsService", "arn:aws:ecs:us-east-1:111122223333:service/payments-prod/payments-api"),
     (("Payments API", "2.2.0", 28, None),)),
    ("merchant-portal", "demo-payments", "container", "production", "high", _ecr(_AWS_PAY, "merchant-portal", "5.1.0"),
     (("Merchant Portal", "5.0.0", 150, 65), ("Merchant Portal", "5.1.0", 65, None))),
    ("merchant-portal dev", "demo-payments", "container", "development", "low", _ecr(_AWS_PAY, "merchant-portal", "5.0.0-dev"),
     (("Merchant Portal", "5.0.0", 95, None),)),
    ("refund-webhook Lambda", "demo-payments", "cloud_resource", "production", "high",
     _arn(_AWS_PAY, "AwsLambdaFunction", "arn:aws:lambda:us-east-1:111122223333:function:refund-webhook"), ()),
    ("pay-db-01", "demo-payments", "vm", "production", "critical", _host("pay-db-01", "prod", "10.20.5.10"), ()),
    ("pay-bastion-01", "demo-payments", "host", "production", "high", _host("pay-bastion-01", "prod", "10.20.0.5"), ()),
    ("edge-01", "demo-platform", "host", "production", "critical", _host("edge-01", "prod", "10.10.0.11"),
     (("Edge Proxy", "2.3.0", 165, None),)),
    ("edge-02", "demo-platform", "host", "production", "critical", _host("edge-02", "prod", "10.10.0.12"),
     (("Edge Proxy", "2.3.0", 165, 52), ("Edge Proxy", "2.4.0", 52, None))),
    ("identity-gateway image", "demo-platform", "image", "production", "critical",
     _ecr(_AWS_PLAT, "identity-gateway", "1.8.2", cloud_resource_type="AwsEcrContainerImage"),
     (("Identity Gateway", "1.8.2", 115, None),)),
    ("identity-gateway staging", "demo-platform", "container", "staging", "medium", _ecr(_AWS_PLAT, "identity-gateway", "1.9.0"),
     (("Identity Gateway", "1.9.0", 18, None),)),
    ("event-bus ECS service", "demo-platform", "cloud_resource", "production", "high",
     _arn(_AWS_PLAT, "AwsEcsService", "arn:aws:ecs:eu-west-1:444455556666:service/platform/event-bus"),
     (("Event Bus", "0.9.0", 135, None),)),
    ("event-broker-02", "demo-platform", "cloud_resource", "production", "high",
     _arn(_AWS_PLAT, "AwsEc2Instance", "arn:aws:ec2:eu-west-1:444455556666:instance/i-0a1b2c3d4e5f60718"),
     (("Event Bus", "0.9.0", 135, 118), ("Event Bus", "1.0.0", 118, None))),
    ("legacy-lb-01", "demo-platform", "host", "production", "medium",
     _host("legacy-lb-01", "mgmt", "10.99.0.4", description="End-of-life load balancer appliance on the management VLAN."), ()),
    ("build-runner-01", "demo-platform", "vm", "development", "low", _host("build-runner-01", "ci", "10.50.2.7"), ()),
    ("jenkins-01", "demo-platform", "vm", "staging", "medium", _host("jenkins-01", "ci", "10.50.2.2"), ()),
)

# system, CVE, scanner, installed version
SCANNER_FINDINGS = (
    ("stg-checkout-01", "CVE-2022-3602", "trivy", "3.0.5"),
    ("refund-webhook Lambda", "CVE-2023-32681", "aws_inspector", "2.28.2"),
    ("refund-webhook Lambda", "CVE-2022-40897", "aws_inspector", "65.5.0"),
    ("pay-db-01", "CVE-2022-0778", "nessus", "1.1.1l"),
    ("pay-db-01", "CVE-2024-6387", "nessus", "9.6p1"),
    ("pay-db-01", "CVE-2021-3449", "nessus", "1.1.1j"),
    ("pay-bastion-01", "CVE-2024-6387", "nessus", "9.6p1"),
    ("pay-bastion-01", "CVE-2023-38545", "nessus", "8.2.1"),
    ("pay-bastion-01", "CVE-2023-38546", "nessus", "8.2.1"),
    ("event-broker-02", "CVE-2022-3602", "aws_inspector", "3.0.5"),
    ("event-broker-02", "CVE-2023-38545", "aws_inspector", "8.2.1"),
    ("legacy-lb-01", "CVE-2014-0160", "nessus", "1.0.1f"),
    ("legacy-lb-01", "CVE-2021-3449", "nessus", "1.1.1j"),
    ("build-runner-01", "CVE-2022-40897", "trivy", "65.5.0"),
    ("build-runner-01", "CVE-2023-28322", "trivy", "8.0.1"),
    ("build-runner-01", "CVE-2023-49083", "trivy", "41.0.5"),
    ("build-runner-01", "CVE-2022-3602", "trivy", "3.0.5"),
    ("build-runner-01", "CVE-2023-38546", "trivy", "8.2.1"),
    ("jenkins-01", "CVE-2024-6387", "nessus", "9.6p1"),
    ("jenkins-01", "CVE-2022-0778", "nessus", "1.1.1l"),
    ("jenkins-01", "CVE-2023-28322", "nessus", "8.0.1"),
)
# fmt: on

# (system, CVE): status, set whatever the dice say otherwise
PINNED_STATUS = {
    ("legacy-lb-01", "CVE-2014-0160"): "Open",
    ("build-runner-01", "CVE-2022-40897"): "Open",
    ("pay-db-01", "CVE-2022-0778"): "In Progress",
    ("refund-webhook Lambda", "CVE-2023-32681"): "In Progress",
    ("build-runner-01", "CVE-2023-38546"): "Closed",
}

SEVERITY_OVERRIDES = {
    ("pay-db-01", "CVE-2022-0778"): (
        "Medium",
        "demo.marco",
        "The database host is not reachable from the internet; TLS is only offered on the private subnet.",
    ),
    ("refund-webhook Lambda", "CVE-2023-32681"): (
        "High",
        "demo.priya",
        "Refunds go out through an authenticated egress proxy, so a leaked Proxy-Authorization header "
        "exposes the proxy credential.",
    ),
}

# (system, CVE): accepted by, reason, days it runs for, sign-off note (None: awaiting sign-off)
RISK_ACCEPTANCES = {
    ("legacy-lb-01", "CVE-2014-0160"): (
        "demo.kwame",
        "End-of-life appliance, reachable only from the management VLAN. Replacement is ordered.",
        45,
        "Agreed until the replacement is in. Keep the VLAN ACL in place.",
    ),
    ("build-runner-01", "CVE-2022-40897"): (
        "demo.sofia",
        "Build runner only installs from our internal package mirror; package_index is never pointed at "
        "untrusted pages.",
        90,
        None,
    ),
}

# (system, CVE): [(author, days after first seen, text)]
COMMENTS = {
    ("pay-web-03", "CVE-2021-44228"): (
        ("demo.priya", 1, "WAF rule blocking ${jndi: lookups is live in front of the legacy checkout nodes."),
        ("demo.marco", 9, "pay-web-03 moves to 3.6.0 in the next maintenance window; it is still on 3.4.0."),
    ),
    ("event-bus ECS service", "CVE-2023-46604"): (
        ("demo.kwame", 2, "Port 61616 is closed to everything outside the VPC. Upgrading the service to 1.0.0."),
    ),
    ("pay-db-01", "CVE-2022-0778"): (
        ("demo.marco", 3, "Patching with the next OS image; lowered to Medium, see the override reason."),
    ),
}

STATUS_WEIGHTS = (("Open", 40), ("In Progress", 20), ("Resolved", 32), ("Closed", 8))
# Days a fix took, by severity
FIX_DAYS = {"Critical": (2, 20), "High": (5, 45), "Medium": (10, 80), "Low": (20, 120), "None": (20, 120)}


@dataclass
class DemoSummary:
    teams: int = 0
    people: int = 0
    vulnerabilities_added: int = 0
    vulnerabilities_reused: int = 0
    apps: int = 0
    systems: int = 0
    findings: int = 0
    by_status: dict = field(default_factory=dict)


def _aware(value):
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _demo_teams() -> list[Team]:
    """The demo teams that exist. Refuses a team that has a demo slug but was
    not made by the seeder."""
    teams = Team.query.filter(Team.slug.in_([slug for slug, _, _ in TEAMS])).all()
    for team in teams:
        if DEMO_MARKER not in (team.description or ""):
            raise DemoDataError(
                f"A team with the slug '{team.slug}' exists and was not made by seed-demo; "
                "rename its slug first. Nothing was changed."
            )
    return teams


def demo_exists() -> bool:
    return bool(_demo_teams())


def _referencing_columns(table_name: str):
    """(table, column, ondelete) for every foreign key that points at ``table_name``."""
    for table in db.metadata.sorted_tables:
        for column in table.columns:
            for fk in column.foreign_keys:
                if fk.column.table.name == table_name:
                    yield table, column, fk.ondelete


def _ids_referenced(table_name: str, ids: list[int], *, ignore: tuple[str, ...] = ()) -> set[int]:
    """Which of ``ids`` some row in another table still points at."""
    found: set[int] = set()
    if not ids:
        return found
    for table, column, _ in _referencing_columns(table_name):
        if table.name == table_name or table.name in ignore:
            continue
        found.update(db.session.execute(db.select(column).where(column.in_(ids)).distinct()).scalars())
    return found


def _delete_rows(table_name: str, ids: list[int]) -> int:
    """Delete rows and what hangs off them, doing what each foreign key's
    ON DELETE says (SQLite here does not enforce them, PostgreSQL does): rows
    that point here are deleted (CASCADE, or no rule), or unlinked (SET NULL).
    A RESTRICT reference that is left means something outside the demo
    depends on it, and stops the removal."""
    ids = sorted(set(ids))
    if not ids:
        return 0
    table = db.metadata.tables[table_name]
    for child, column, ondelete in list(_referencing_columns(table_name)):
        if child is table:
            continue
        if ondelete == "SET NULL":
            db.session.execute(child.update().where(column.in_(ids)).values({column.name: None}))
        elif ondelete == "RESTRICT":
            if db.session.execute(db.select(func.count()).select_from(child).where(column.in_(ids))).scalar():
                raise DemoDataError(f"Rows in {child.name} still use demo {table_name}; nothing was removed.")
        elif "id" in child.columns:
            _delete_rows(child.name, db.session.execute(db.select(child.c.id).where(column.in_(ids))).scalars().all())
        else:
            db.session.execute(child.delete().where(column.in_(ids)))
    return db.session.execute(table.delete().where(table.c.id.in_(ids))).rowcount


def remove_demo(*, actor_id: int | None = None) -> dict:
    """Delete everything the seeder made, and whatever people added inside
    the demo teams. The caller commits."""
    teams = _demo_teams()
    team_ids = [t.id for t in teams]
    db.session.flush()

    def ids_of(model, *criteria):
        return [row[0] for row in db.session.query(model.id).filter(*criteria)]

    counts = {"teams": 0, "findings": 0, "systems": 0, "apps": 0, "vulnerabilities": 0, "people": 0}
    if team_ids:
        counts["findings"] = _delete_rows("findings", ids_of(Finding, Finding.team_id.in_(team_ids)))
        counts["systems"] = _delete_rows("systems", ids_of(System, System.team_id.in_(team_ids)))
        product_ids = ids_of(Product, Product.team_id.in_(team_ids))
        counts["apps"] = _delete_rows("products", product_ids)
        counts["vulnerabilities"] = _delete_rows(
            "vulnerabilities", ids_of(Vulnerability, Vulnerability.team_id.in_(team_ids))
        )
        # The audit trail of the demo goes with it; the removal itself is logged below.
        AuditLog.query.filter(AuditLog.team_id.in_(team_ids)).delete(synchronize_session=False)
        counts["teams"] = _delete_rows("teams", team_ids)

    # CVEs the seeder added, unless something outside the demo uses them now;
    # those stay, without the demo mark.
    marked = [
        row[0]
        for row in db.session.query(VulnerabilitySource.vulnerability_id)
        .filter(VulnerabilitySource.source == DEMO_SOURCE)
        .distinct()
    ]
    in_use = _ids_referenced("vulnerabilities", marked, ignore=("vulnerability_sources",))
    VulnerabilitySource.query.filter(
        VulnerabilitySource.source == DEMO_SOURCE, VulnerabilitySource.vulnerability_id.in_(in_use)
    ).delete(synchronize_session=False)
    counts["vulnerabilities"] += _delete_rows("vulnerabilities", [v for v in marked if v not in in_use])

    # People: deleted unless something still points at them (say, an audit
    # entry for something done as them); those stay inactive.
    people = [
        u
        for u in User.query.filter(User.username.in_([p[0] for p in PEOPLE])).all()
        if (u.email or "").endswith("@example.com")
    ]
    keep = _ids_referenced("users", [u.id for u in people])
    for user in people:
        if user.id in keep:
            user.is_active = False
    db.session.flush()
    counts["people"] = _delete_rows("users", [u.id for u in people if u.id not in keep])
    db.session.expire_all()
    if any(counts.values()):
        db.session.add(
            log_audit_event(
                actor_id=actor_id, action="demo.removed", resource="teams", record_id=None, new_values=counts
            )
        )
    return counts


def _weighted(rng: random.Random, weights) -> str:
    return rng.choices([k for k, _ in weights], weights=[w for _, w in weights])[0]


def seed_demo(*, seed: int = 1, now: datetime | None = None, actor_id: int | None = None) -> DemoSummary:
    """Add the demo. Refuses if it is already there (remove it first). The
    caller commits."""
    if _demo_teams():
        raise DemoDataError("Demo data is already loaded. Use --reset to replace it or --remove to delete it.")
    rng = random.Random(seed)
    now = now or datetime.now(UTC)
    summary = DemoSummary()

    def ago(days: float) -> datetime:
        return now - timedelta(days=days)

    # Teams and people
    teams = {}
    for slug, name, description in TEAMS:
        team = Team(slug=slug, name=name, description=f"{description} {DEMO_MARKER} Made by flask seed-demo.")
        db.session.add(team)
        teams[slug] = team
    db.session.flush()
    summary.teams = len(teams)

    people = {}
    for username, first, last, role, team_slug in PEOPLE:
        user = User.query.filter_by(username=username).first()
        if user is None:
            if User.query.filter_by(email=f"{username}@example.com").first() is not None:
                raise DemoDataError(f"The email {username}@example.com is taken. Nothing was changed.")
            user = User(username=username, email=f"{username}@example.com")
            db.session.add(user)
        elif not (user.email or "").endswith("@example.com"):
            raise DemoDataError(f"A user named '{username}' exists and is not a demo person. Nothing was changed.")
        # Sign-in disabled: an unusable random password, and inactive.
        user.first_name, user.last_name, user.role = first, last, role
        user.password_hash = hash_password(secrets.token_urlsafe(32))
        user.is_active = False
        db.session.flush()
        if team_slug:
            db.session.add(UserTeam(user_id=user.id, team_id=teams[team_slug].id, is_default=True))
        people[username] = user
    summary.people = len(people)
    db.session.flush()

    # Vulnerabilities
    vulns = {}
    for cve in CVES:
        vuln = Vulnerability.query.filter_by(cve_id=cve.cve_id).first()
        if vuln is not None:
            summary.vulnerabilities_reused += 1
        else:
            vuln = Vulnerability(
                cve_id=cve.cve_id,
                title=cve.title,
                description=f"{cve.title}. Affects {cve.package} before {cve.fixed}.",
                severity=cve.severity,
                cvss_score=Decimal(cve.cvss),
                cvss_vector=cve.vector,
                cvss_version="3.1",
                cwe_id=cve.cwe,
                references_json=[f"https://nvd.nist.gov/vuln/detail/{cve.cve_id}"],
                known_exploited=cve.kev_added is not None,
                kev_date_added=date.fromisoformat(cve.kev_added) if cve.kev_added else None,
                epss_score=Decimal(cve.epss),
                published_date=date.fromisoformat(cve.published),
            )
            db.session.add(vuln)
            db.session.flush()
            db.session.add(
                VulnerabilitySource(
                    vulnerability_id=vuln.id,
                    source=DEMO_SOURCE,
                    source_id=cve.cve_id,
                    raw_json={"note": "Added by flask seed-demo. EPSS is approximate until the EPSS job runs."},
                )
            )
            summary.vulnerabilities_added += 1
        vulns[cve.cve_id] = vuln
    advisory = Vulnerability(
        title=ADVISORY["title"],
        description=ADVISORY["description"],
        severity=ADVISORY["severity"],
        cwe_id=ADVISORY["cwe_id"],
        references_json=[],
        team_id=teams["demo-payments"].id,
        created_by=people["demo.priya"].id,
        published_date=ago(70).date(),
    )
    db.session.add(advisory)
    vulns[ADVISORY_KEY] = advisory
    packages = {c.cve_id: c for c in CVES}
    db.session.flush()

    # Apps and the versions vulnerabilities affect
    versions = {}
    for name, team_slug, owner, description, releases in APPS:
        product = Product(name=name, description=description, team_id=teams[team_slug].id, created_by=people[owner].id)
        db.session.add(product)
        db.session.flush()
        db.session.add(ProductOwner(product_id=product.id, user_id=people[owner].id))
        for version, released in releases:
            pv = ProductVersion(product_id=product.id, version=version, release_date=ago(released).date())
            db.session.add(pv)
            versions[(name, version)] = pv
    summary.apps = len(APPS)
    db.session.flush()
    # Systems, what they ran when, and when each vulnerability was found to
    # affect an app version. Each change goes through the real deployment
    # sync at its date, so findings open and resolve as they would have, and
    # the nightly sync has nothing to change afterwards.
    systems = {}
    team_people = {
        slug: [people[u] for u, _, _, role, t in PEOPLE if t == slug and role == "Analyst"] for slug, _, _ in TEAMS
    }
    events = []
    for key, team_slug, system_type, env, crit, fields, runs in SYSTEMS:
        fields = dict(fields)
        system = System(
            name=key,
            system_type=system_type,
            environment=env,
            criticality=crit,
            team_id=teams[team_slug].id,
            owner_id=team_people[team_slug][0].id,
            ip_addresses=fields.pop("ip_addresses", []),
            tags=["demo"],
            last_seen_at=ago(rng.uniform(0, 1)),
            created_at=ago(max([start for _, _, start, _ in runs], default=170) + rng.uniform(1, 10)),
            **fields,
        )
        if not system.identifier:
            system.identifier = (system.image_ref or system.fqdn or system.hostname or key).lower()
        db.session.add(system)
        systems[key] = system
        for app, version, start, end in runs:
            events.append((start, "deploy", key, (app, version)))
            if end is not None:
                events.append((end, "undeploy", key, (app, version)))
    for link in APP_LINKS:
        events.append((link[-1], "link", None, link))
    summary.systems = len(systems)
    db.session.flush()

    # Oldest first; on the same day the new version comes before the old one
    # goes (as in a rolling upgrade), then new links.
    order = {"deploy": 0, "undeploy": 1, "link": 2}
    events.sort(key=lambda e: (-e[0], order[e[1]]))
    for days, kind, key, payload in events:
        if kind == "link":
            app, version, vuln_key, fixed_in, mitigation, notes, _ = payload
            pv = versions[(app, version)]
            link = VulnerabilityVersion(
                vulnerability_id=vulns[vuln_key].id,
                product_version_id=pv.id,
                affected=True,
                fixed_in_version=fixed_in,
                mitigation_status=mitigation,
                notes=notes,
                created_at=ago(days),
                updated_at=ago(days),
            )
            if (app, version, vuln_key) == ("Payments API", "2.2.0", "CVE-2023-49083"):
                # An app-level owner and due date (both optional, never set for you).
                link.owner_id = people["demo.marco"].id
                link.sla_due_at = now + timedelta(days=2)
            db.session.add(link)
            db.session.flush()
            system_ids = systems_running([pv.id])
        else:
            system, pv = systems[key], versions[payload]
            if kind == "deploy":
                db.session.add(SystemDeployment(system_id=system.id, product_version_id=pv.id, created_at=ago(days)))
            else:
                SystemDeployment.query.filter_by(system_id=system.id, product_version_id=pv.id).delete(
                    synchronize_session=False
                )
            system_ids = [system.id]
        sync_deployment_findings(system_ids, now=ago(days))
    db.session.flush()

    # Scanner findings. What is still open was mostly found lately; what is
    # fixed spreads over the six months. The status is settled below.
    scanner_status = {}
    for key, cve_id, scanner, installed in SCANNER_FINDINGS:
        system, vuln = systems[key], vulns[cve_id]
        status = PINNED_STATUS.get((key, cve_id)) or _weighted(rng, STATUS_WEIGHTS)
        if (key, cve_id) in PINNED_STATUS:
            first_seen = ago(rng.uniform(20, 75))
        elif status in ("Open", "In Progress"):
            first_seen = ago(rng.uniform(1, 45))
        else:
            first_seen = ago(rng.uniform(15, 170))
        finding = Finding(
            vulnerability_id=vuln.id,
            system_id=system.id,
            team_id=system.team_id,
            status="Open",
            source=f"scanner:{scanner}",
            package_name=packages[cve_id].package,
            installed_version=installed,
            fixed_version=packages[cve_id].fixed,
            first_seen_at=first_seen,
            last_seen_at=first_seen,
        )
        finding.vulnerability, finding.system = vuln, system
        db.session.add(finding)
        db.session.flush()
        scanner_status[finding.id] = status
        db.session.add(FindingObservation(finding_id=finding.id, source=f"scanner:{scanner}", observed_at=first_seen))

    # Life after first sight: who works on it, how far it got, and when.
    findings = Finding.query.filter(Finding.team_id.in_([t.id for t in teams.values()])).order_by(Finding.id).all()
    for f in findings:
        cve_key = f.vulnerability.cve_id or ADVISORY_KEY
        team_slug = next(s for s, t in teams.items() if t.id == f.team_id)
        first_seen = _aware(f.first_seen_at)
        severity = f.effective_severity
        if is_deployment_source(f.source):
            # The sync decided Open or Resolved from what the system runs.
            status = f.status
            if status == "Open" and rng.random() < 0.4:
                status = "In Progress"
        else:
            status = scanner_status[f.id]
        override = SEVERITY_OVERRIDES.get((f.system.name, cve_key))
        if override:
            f.severity_override, who, f.severity_override_reason = override
            f.severity_override_by = people[who].id
            f.severity_override_at = min(first_seen + timedelta(days=2), now - timedelta(hours=2))
            severity = f.severity_override
        f.sla_due_at = first_seen + timedelta(days=resolve_finding_sla_days(f))
        if status in ("Resolved", "Closed"):
            if f.resolved_at is None:
                low, high = FIX_DAYS.get(severity, FIX_DAYS["Medium"])
                f.resolved_at = min(first_seen + timedelta(days=rng.uniform(low, high)), now - timedelta(hours=6))
            f.last_seen_at = f.resolved_at if status == "Resolved" else now - timedelta(days=rng.uniform(0, 1))
            updated = _aware(f.resolved_at)
        else:
            f.resolved_at = None
            f.last_seen_at = now - timedelta(hours=rng.uniform(1, 36))
            # Half of the open work was touched in the last two weeks.
            since = max(first_seen, now - timedelta(days=14)) if rng.random() < 0.5 else first_seen
            updated = since + (now - since) * rng.random()
        f.status = status
        if status != "Open" or rng.random() < 0.6:
            f.assigned_to = rng.choice(team_people[team_slug]).id
        if status == "Closed":
            db.session.add(
                FindingComment(
                    finding_id=f.id,
                    author_id=f.assigned_to,
                    body="Closed as a false positive: the package is on disk but nothing loads it.",
                    created_at=f.resolved_at,
                    updated_at=f.resolved_at,
                )
            )
        acceptance = RISK_ACCEPTANCES.get((f.system.name, cve_key))
        if acceptance:
            who, reason, days, signoff = acceptance
            f.risk_accepted = True
            f.risk_accepted_at = now - timedelta(days=12)
            f.risk_accepted_until = f.risk_accepted_at + timedelta(days=days)
            f.risk_accepted_by = people[who].id
            f.risk_acceptance_reason = reason
            if signoff:
                f.risk_signoff_by = people["demo.morgan"].id
                f.risk_signoff_at = now - timedelta(days=10)
                f.risk_signoff_note = signoff
            updated = max(updated, now - timedelta(days=10))
        for author, after, body in COMMENTS.get((f.system.name, cve_key), ()):
            when = min(first_seen + timedelta(days=after), now - timedelta(hours=1))
            db.session.add(
                FindingComment(
                    finding_id=f.id, author_id=people[author].id, body=body, created_at=when, updated_at=when
                )
            )
        if status in ("Open", "In Progress") and f.source.startswith("scanner:"):
            db.session.add(
                FindingEvidence(
                    finding_id=f.id,
                    source=f.source,
                    occurrence="legacy",
                    package_name=f.package_name,
                    installed_version=f.installed_version,
                    fixed_version=f.fixed_version,
                    last_seen_at=f.last_seen_at,
                )
            )
        # Set last, with everything else, so the flush keeps it.
        f.updated_at = updated
        summary.by_status[status] = summary.by_status.get(status, 0) + 1
    summary.findings = len(findings)
    db.session.flush()

    db.session.add(
        log_audit_event(
            actor_id=actor_id,
            action="demo.seeded",
            resource="teams",
            record_id=None,
            new_values={"teams": [t.slug for t in teams.values()], "findings": summary.findings, "seed": seed},
        )
    )
    return summary


def demo_counts() -> dict:
    """What the demo teams hold now (for the CLI and tests)."""
    team_ids = [t.id for t in _demo_teams()]
    if not team_ids:
        return {}
    rows = (
        db.session.query(Finding.status, func.count(Finding.id))
        .filter(Finding.team_id.in_(team_ids))
        .group_by(Finding.status)
        .all()
    )
    return dict(rows)
