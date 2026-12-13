# AWS integration

UVT treats AWS resources as systems and AWS security findings as findings.
There are three ways in, all feeding the same parsers, so a resource is one
system whichever path reports it:

| Path | Use it for | Freshness |
|---|---|---|
| **Connector** (plugin `aws-security-findings`) | The normal setup: UVT pulls from AWS on a schedule | Each run (incremental) |
| **EventBridge → webhook** | Near-real-time push of new and updated findings | Seconds |
| **File import** (`/api/imports/aws_*`, Import scan results) | One-off loads, or accounts UVT cannot reach | Manual |

## What becomes what

| AWS | System (type) | Identity |
|---|---|---|
| ECR image | `image` | `ecr:<account>/<repository>@<digest>`; tags are labels |
| ECS service | `service` | service ARN |
| ECS cluster | `cloud_resource` | cluster ARN |
| EC2 instance | `vm` | instance ARN (also when a source only gives `i-...`) |
| Lambda function | `service` | function ARN without version/alias |
| EKS cluster, S3 bucket, RDS instance, IAM user/role, ... | `cloud_resource` | ARN |

GuardDuty findings about an ECS task are recorded on the task's ECS service
(tasks come and go; the service is what you fix).

Findings with a CVE (Inspector, ECR scans, Inspector via Security Hub) attach
to the CVE. Findings without one (GuardDuty threat types, Security Hub control
checks such as `ECS.2`) become team-owned advisories keyed by type or control,
with the specific detection on the finding's details. When AWS archives,
resolves or passes a finding, UVT resolves it too; findings suppressed in AWS
are ignored.

Each system records `cloud_provider`, `cloud_account_id`, `cloud_region`,
`cloud_resource_type` and the ARN (`cloud_resource_id`). `GET /api/systems`
filters on `cloud_provider` and `cloud_account_id`.

## Connector

Admin → Plugins → **AWS security findings** → Configure, then enable it and
set a schedule (e.g. every 60 minutes; `flask run-plugins --only-due` or
Celery beat runs due plugins).

| Field | Meaning |
|---|---|
| Team | Team ID that owns the systems and findings (teams are isolated) |
| Per-account teams | `111111111111=3, 222222222222=5` to split accounts between teams |
| Role ARNs | One role per account to assume; empty uses the server's own credentials |
| External ID | Sent with `sts:AssumeRole` when the role's trust policy requires it |
| Regions | Regions to read, e.g. `us-east-1, eu-west-1` |
| Sources | `securityhub` (default), `inspector`, `guardduty`, `ecr` |
| Minimum severity | Skip lower findings (closures always apply). Default Medium |
| Include Security Hub control checks | CSPM control results (default on) |
| ECR repositories / images per repository | Basic-scan coverage: which repositories (empty = all) and how many of the newest tagged images |
| First run looks back | Days of history on the first run (default 30); later runs are incremental |
| Most findings per run | Safety cap; a capped run resumes where it stopped (Security Hub, GuardDuty) |

**Choosing sources.** Security Hub aggregates Inspector and GuardDuty, so with
Security Hub enabled `securityhub` alone covers vulnerabilities, threats and
control checks. Add `inspector` or `guardduty` only for accounts without
Security Hub; when you do, those products are excluded from the Security Hub
pull so nothing is ingested twice. Add `ecr` for repositories on ECR *basic*
scanning (its results are not in Security Hub or Inspector); repositories on
enhanced scanning are covered by Inspector.

**Credentials.** The connector uses the default AWS credential chain of the
process that runs plugins: the ECS task role, an EC2 instance profile,
`AWS_*` environment variables, or a mounted profile. No AWS keys are stored
in UVT. For several accounts, give that identity `sts:AssumeRole` on a
read-only role in each account:

Role in each scanned account, **permissions**:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "UvtReadSecurityFindings",
    "Effect": "Allow",
    "Action": [
      "securityhub:GetFindings",
      "inspector2:ListFindings",
      "guardduty:ListDetectors",
      "guardduty:ListFindings",
      "guardduty:GetFindings",
      "ecr:DescribeRepositories",
      "ecr:DescribeImages",
      "ecr:DescribeImageScanFindings"
    ],
    "Resource": "*"
  }]
}
```

**Trust policy** (replace the principal with the role UVT runs as):

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::<uvt-account>:role/<uvt-runtime-role>"},
    "Action": "sts:AssumeRole",
    "Condition": {"StringEquals": {"sts:ExternalId": "<external-id>"}}
  }]
}
```

With Security Hub's cross-region aggregation and a delegated administrator
account, one role in the administrator account and its aggregation region
covers the whole organization.

Run results (Admin → Plugins → runs) list counts per source, account and
region, plus any per-region errors (an AccessDenied in one region does not
stop the others; the run fails only if every pull fails).

## EventBridge → webhook

1. Admin → Webhooks → **New webhook**: format *AWS Security Hub*, *Amazon
   Inspector* or *Amazon GuardDuty*; Authentication **Static key header (for
   Amazon EventBridge)**. Copy the URL and secret (shown once).
2. EventBridge → Connections → Create: authorization type **API Key**, key
   name `X-UVT-Webhook-Key`, value = the secret.
3. API destinations → Create: the URL, method POST, that connection.
4. A rule per region (or on the aggregation region) with the API destination
   as target and the event unchanged:

| Format | Event pattern |
|---|---|
| Security Hub | `{"source":["aws.securityhub"],"detail-type":["Security Hub Findings - Imported"]}` |
| Inspector | `{"source":["aws.inspector2"],"detail-type":["Inspector2 Finding"]}` |
| GuardDuty | `{"source":["aws.guardduty"],"detail-type":["GuardDuty Finding"]}` |

UVT must be reachable from AWS over HTTPS. Static-key endpoints accept the
secret in `X-UVT-Webhook-Key` (or `Authorization: Bearer`); only its SHA-256
is stored. Because nothing binds a static-key request to a moment, events
older than 24 hours (EventBridge's own retry limit) are refused, so a
captured event cannot be replayed later to reopen a fixed finding. Prefer
signed (HMAC) endpoints for senders that can sign.

ECR basic scanning's EventBridge event ("ECR Image Scan") carries only
severity counts, not findings; use the connector's `ecr` source instead, or
enable enhanced scanning and use Inspector events.

## File import

Import scan results → scanner *AWS Security Hub*, *Amazon Inspector / ECR
enhanced scan*, *Amazon ECR basic scan* or *Amazon GuardDuty*, with the JSON
from:

```sh
aws securityhub get-findings --filters '{"RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}' > hub.json
aws inspector2 list-findings > inspector.json
aws guardduty get-findings --detector-id <id> --finding-ids <ids...> > guardduty.json
aws ecr describe-image-scan-findings --repository-name <repo> --image-id imageTag=<tag> > ecr.json
```

A single finding, a list, or an EventBridge event also work.
