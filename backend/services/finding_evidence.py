"""Reconcile active imported occurrences independently of the finding's workflow."""

import hashlib
import json

from ..models import FindingEvidence

_LIMITS = {"package_name": 255, "installed_version": 120, "fixed_version": 120, "location": 500, "source_ref": 255}


def _fields(item):
    return {name: str(value)[:limit] if (value := getattr(item, name)) else None for name, limit in _LIMITS.items()}


def _matches(row, fields):
    # Some providers send a fixed event with just the provider's reference.
    # A missing selector means all occurrences in that source matching the rest.
    return all(
        not fields[key] or getattr(row, key) == fields[key] or (key == "source_ref" and row.occurrence == "legacy")
        for key in ("source_ref", "package_name", "location", "installed_version")
    )


def record_evidence(finding, source, item, now):
    fields = _fields(item)
    # Keep the primary key bounded even for long paths and provider references.
    # A fixed-version recommendation can change without a new occurrence.
    identity = [fields[k] for k in ("source_ref", "package_name", "location", "installed_version")]
    key = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    for row in finding.evidence:
        if row.source == source and row.occurrence == key:
            row.last_seen_at = now
            row.fixed_version = fields["fixed_version"]
            break
    else:
        finding.evidence[:] = [
            e for e in finding.evidence if not (e.source == source and e.occurrence == "legacy" and _matches(e, fields))
        ]
        row = FindingEvidence(source=source, occurrence=key, last_seen_at=now, **fields)
        finding.evidence.append(row)
    _project(finding, row)
    return row


def _project(finding, row):
    """Keep the legacy summary fields together, from one surviving occurrence."""
    finding.source = row.source
    for key in ("package_name", "installed_version", "fixed_version", "location"):
        setattr(finding, key, getattr(row, key))


def retire_evidence(finding, source, *, fixed=None, seen=None):
    """Return the number of occurrences retired, never crossing source boundaries."""
    fields = _fields(fixed) if fixed is not None else None
    removed = [
        row
        for row in finding.evidence
        if row.source == source and (seen is None or row not in seen) and (fields is None or _matches(row, fields))
    ]
    if removed:
        for row in removed:
            finding.evidence.remove(row)
        if finding.evidence:
            _project(finding, max(finding.evidence, key=lambda row: (row.last_seen_at, row.source, row.occurrence)))
    return len(removed)
