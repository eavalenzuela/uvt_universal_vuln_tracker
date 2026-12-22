# UVT reliability and remediation plan

Baseline: v4.19.0 (51267c2). The goal is to give analysts a dependable answer to what is affected, who owns it and how exposure has changed. Keep the shared vulnerability catalog and one workflow per vulnerability and system.

## P0 — Reconcile scanner evidence

Implemented in migration `0015` and the scanner import and finding detail workflows. [API behavior](../BACKEND.md#scanner-reconciliation-and-historical-reports)

In v4.19.0 a clean rescan of an explicit target could leave work open. A fixed result could close another source’s active finding. Multiple affected packages could collapse to the last package displayed.

- Track active evidence by finding, source and affected occurrence. Keep the observation history and the existing single-package fields for older clients. Show all active occurrences in finding detail.
- Separate coverage from positive results. A complete scan can retire omitted evidence only for its own source on covered systems. Default imports are partial. An invalid file must roll back. Never infer coverage of every system from an empty report.
- A source can withdraw its own evidence. Resolve only after the final applicable occurrence is gone. Preserve human closures, accepted risks on automatic reconciliation, team isolation and the existing reopen/SLA workflow.
- Record coverage and import counts in the audit trail. Make a full rescan an explicit choice and offer a preview before committing changes.
- Verify clean, partial, repeated and malformed imports, conflicting sources, multiple packages and locations, upgrades, team boundaries, and query counts on batched imports.

## P0 — Preserve historical product risk

Implemented in the product risk report and dashboard widgets. [Collection and rollout](../DEPLOYMENT.md#product-risk-collection)

In v4.19.0 the report grouped current finding state by its most recent edit. Editing or resolving a finding could change earlier periods.

- Capture immutable daily UTC measurements per product version and team, including effective severity, weighted risk and overdue counts. Schedule collection with Celery Beat and provide a CLI command for installations without a worker.
- Use the latest measurement in each completed day, ISO week or month. Use current data for the ongoing period and label it. Rank products by the most recent measurement rather than summing repeated samples.
- Keep product filters and team scoping. Begin history at the first measurement. Never invent values for pre-upgrade dates or missed collections.
- Verify resolution, reopening, SLA expiry, product changes, zero exposure, idempotent collection, date boundaries, visibility and dashboard rendering.

## P1 — Make the day-to-day workflow reliable

1. **Implemented.** Align Open and Unresolved labels and the awaiting-sign-off drill-down. Verify each dashboard count against its destination.
2. **Implemented.** [Recovery procedure](../DEPLOYMENT.md#backup). Back up database and runtime files together. Rehearse a restore with evidence and align the Windows and Unix upgrade procedures.
3. **Implemented.** Add import history, stale inventory indicators, retirement and merge workflows, and a data quality view for missing ownership or coverage.
4. **Implemented.** Group related findings into remediation campaigns with an owner, deadline and progress. Support configurable approval rules for risk acceptance.
5. **Implemented.** Automate browser journeys from first setup through import, triage and export. Repair the two-server quick start, consolidate release metadata and validate generated API operations in CI.

## P2 and later

Add shared finding views, routing rules, custom fields, CMDB integration and executive reporting as teams need them. Improve mobile filters, keyboard access and localization. Extract oversized route handlers incrementally and add repeatable performance checks.

## Rollout

Follow the [offline recovery procedure](../DEPLOYMENT.md#backup) before upgrading through `0017`. Refresh each source with partial imports before the first full rescan. Test the upgrade and downgrade on a disposable copy, then enable daily collection. Compare a known multi-source import and one reporting period against the underlying records before expanding the pilot. Downgrading to `0014` drops the new evidence, snapshots, import aliases, campaigns and approval flags.
