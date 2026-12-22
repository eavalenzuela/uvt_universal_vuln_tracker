"""Findings: a vulnerability in a specific system.

The vulnerability is the CVE (shared facts: CVSS, EPSS, KEV, description).
The finding is where the work happens: status, assignee, SLA, an optional
severity override for the system's context, risk acceptance with a separate
Admin sign-off, comments and evidence. A finding belongs to its system's team.
See docs/plans/done/v4-vulnerabilities-findings-systems.md.
"""

from datetime import UTC, datetime

from ..database import TZDateTime, db

FINDING_STATUSES = ("Open", "In Progress", "Resolved", "Closed")
OPEN_FINDING_STATUSES = ("Open", "In Progress")
SEVERITIES = ("Critical", "High", "Medium", "Low", "None")


class Finding(db.Model):
    __tablename__ = "findings"
    __table_args__ = (
        db.UniqueConstraint("vulnerability_id", "system_id", name="uq_findings_vulnerability_system"),
        db.CheckConstraint("status IN ('Open', 'In Progress', 'Resolved', 'Closed')", name="ck_findings_status"),
        db.CheckConstraint(
            "severity_override IS NULL OR severity_override IN ('Critical', 'High', 'Medium', 'Low', 'None')",
            name="ck_findings_severity_override",
        ),
        db.Index("ix_findings_team_status", "team_id", "status"),
    )

    id = db.Column(db.Integer, primary_key=True)
    vulnerability_id = db.Column(
        db.Integer, db.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    system_id = db.Column(db.Integer, db.ForeignKey("systems.id", ondelete="CASCADE"), nullable=False, index=True)
    # Copied from the system and kept in step with it; scoping filters on it.
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="RESTRICT"), nullable=False, index=True)

    status = db.Column(db.String(20), default="Open", nullable=False, index=True)
    resolved_at = db.Column(TZDateTime)
    sla_due_at = db.Column(TZDateTime, index=True)

    # Severity in this system's context. NULL = inherit the vulnerability's.
    severity_override = db.Column(db.String(20))
    severity_override_reason = db.Column(db.Text)
    severity_override_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    severity_override_at = db.Column(TZDateTime)

    # Where on the system.
    package_name = db.Column(db.String(255), index=True)
    installed_version = db.Column(db.String(120))
    fixed_version = db.Column(db.String(120))
    location = db.Column(db.String(500))
    details = db.Column(db.Text)

    source = db.Column(db.String(120), index=True)
    first_seen_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    last_seen_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)

    # Store the rule at request time. Pending requests leave the SLA running.
    risk_approval_required = db.Column(db.Boolean, default=False, server_default=db.false(), nullable=False)
    risk_accepted = db.Column(db.Boolean, default=False, server_default=db.false(), nullable=False, index=True)
    risk_accepted_at = db.Column(TZDateTime)
    risk_accepted_until = db.Column(TZDateTime, index=True)
    risk_accepted_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    risk_acceptance_reason = db.Column(db.Text)
    # Sign-off is cleared whenever the
    # acceptance it signs is revoked, lapses or is replaced.
    risk_signoff_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    risk_signoff_at = db.Column(TZDateTime)
    risk_signoff_note = db.Column(db.Text)

    assigned_to = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    updated_at = db.Column(
        TZDateTime,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    vulnerability = db.relationship("Vulnerability")
    system = db.relationship("System", back_populates="findings")
    team = db.relationship("Team", foreign_keys=[team_id])
    assignee = db.relationship("User", foreign_keys=[assigned_to])
    creator = db.relationship("User", foreign_keys=[created_by])
    risk_accepter = db.relationship("User", foreign_keys=[risk_accepted_by])
    risk_signer = db.relationship("User", foreign_keys=[risk_signoff_by])
    severity_overrider = db.relationship("User", foreign_keys=[severity_override_by])
    comments = db.relationship(
        "FindingComment", back_populates="finding", cascade="all, delete-orphan", passive_deletes=True
    )
    attachments = db.relationship(
        "FindingAttachment", back_populates="finding", cascade="all, delete-orphan", passive_deletes=True
    )
    evidence = db.relationship("FindingEvidence", cascade="all, delete-orphan")
    observations = db.relationship(
        "FindingObservation", back_populates="finding", cascade="all, delete-orphan", passive_deletes=True
    )
    tickets = db.relationship(
        "FindingTicket", back_populates="finding", cascade="all, delete-orphan", passive_deletes=True
    )

    @property
    def effective_severity(self) -> str:
        if self.severity_override:
            return self.severity_override
        sev = getattr(self.vulnerability, "severity", None)
        return sev if sev in SEVERITIES else "Medium"


class FindingComment(db.Model):
    __tablename__ = "finding_comments"

    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    updated_at = db.Column(
        TZDateTime,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    finding = db.relationship("Finding", back_populates="comments")
    author = db.relationship("User", foreign_keys=[author_id])


class FindingAttachment(db.Model):
    """Evidence on a finding (scanner output, screenshots, proof of fix).

    Files live on disk; the row holds metadata and a SHA-256 for tamper checks.
    """

    __tablename__ = "finding_attachments"

    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = db.Column(db.String(255), nullable=False)
    content_type = db.Column(db.String(120), nullable=False)
    size_bytes = db.Column(db.Integer, nullable=False)
    sha256 = db.Column(db.String(64), nullable=False, index=True)
    storage_path = db.Column(db.String(500), nullable=False)
    description = db.Column(db.String(500))
    uploaded_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)

    finding = db.relationship("Finding", back_populates="attachments")
    uploader = db.relationship("User", foreign_keys=[uploaded_by])


class FindingObservation(db.Model):
    """One sighting of a finding by a source (a scan, a webhook delivery)."""

    __tablename__ = "finding_observations"

    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    source = db.Column(db.String(120), nullable=False, index=True)
    source_ref = db.Column(db.String(255))
    raw_json = db.Column(db.JSON)
    observed_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False, index=True)

    finding = db.relationship("Finding", back_populates="observations")


TICKET_TRACKERS = ("jira", "linear")


class FindingTicket(db.Model):
    """The issue a finding has in an external tracker (v4.12.0).

    One per finding, tracker and target (a Jira site + project, a Linear
    team), so later events update, comment on, close or reopen that issue
    instead of opening another.
    """

    __tablename__ = "finding_tickets"
    __table_args__ = (
        db.UniqueConstraint("finding_id", "tracker", "target", name="uq_finding_tickets_finding_tracker_target"),
    )

    id = db.Column(db.Integer, primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    tracker = db.Column(db.String(16), nullable=False, index=True)
    target = db.Column(db.String(255), nullable=False)
    issue_id = db.Column(db.String(100), nullable=False)  # Jira key / Linear issue id
    issue_key = db.Column(db.String(100))  # what people call it: SEC-12, ENG-123
    url = db.Column(db.String(1000))
    title = db.Column(db.String(500))
    state = db.Column(db.String(16), default="open", server_default="open", nullable=False)  # open | closed
    last_error = db.Column(db.Text)
    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    updated_at = db.Column(
        TZDateTime,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    finding = db.relationship("Finding", back_populates="tickets")


class FindingEvidence(db.Model):
    """A currently reported occurrence. Observations remain the append-only history."""

    __tablename__ = "finding_evidence"
    finding_id = db.Column(db.Integer, db.ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True)
    source = db.Column(db.String(120), primary_key=True)
    occurrence = db.Column(db.String(64), primary_key=True)
    source_ref = db.Column(db.String(255))
    package_name = db.Column(db.String(255))
    installed_version = db.Column(db.String(120))
    fixed_version = db.Column(db.String(120))
    location = db.Column(db.String(500))
    last_seen_at = db.Column(TZDateTime, nullable=False)


class Campaign(db.Model):
    __tablename__ = "campaigns"

    id = db.Column(db.Integer, primary_key=True)
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="CASCADE"), nullable=False, index=True)
    name = db.Column(db.String(160), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"))
    deadline = db.Column(db.Date, nullable=False)


class CampaignFinding(db.Model):
    __tablename__ = "campaign_findings"

    campaign_id = db.Column(db.Integer, db.ForeignKey("campaigns.id", ondelete="CASCADE"), primary_key=True)
    finding_id = db.Column(db.Integer, db.ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True, index=True)
