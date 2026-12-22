"""Systems: the deployed things that have findings.

A *system* is a host, VM, container, image, cloud resource or service. Apps
(products and their versions) are the software we build and are affected by
vulnerabilities in their code; systems are where software is deployed and
where a vulnerability becomes a *finding*. See
docs/plans/done/v4-vulnerabilities-findings-systems.md.
"""

from datetime import UTC, datetime

from ..database import TZDateTime, db

SYSTEM_TYPES = ("host", "vm", "container", "image", "cloud_resource", "service", "other")
ENVIRONMENTS = ("production", "staging", "development", "test", "other")
CRITICALITIES = ("critical", "high", "medium", "low")


class System(db.Model):
    __tablename__ = "systems"
    __table_args__ = (
        db.CheckConstraint(
            "system_type IN ('host', 'vm', 'container', 'image', 'cloud_resource', 'service', 'other')",
            name="ck_systems_system_type",
        ),
        # Import matching key: one system per identifier within a team. NULL
        # identifiers (manually created systems) never collide.
        db.UniqueConstraint("team_id", "system_type", "identifier", name="uq_systems_team_type_identifier"),
    )

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False, index=True)
    system_type = db.Column(db.String(32), nullable=False, default="host", index=True)
    # Normalised matching key used by imports: lowercased hostname/FQDN for
    # hosts and VMs, the image reference for images/containers, the ARN or
    # resource id for cloud resources.
    identifier = db.Column(db.String(500), index=True)
    hostname = db.Column(db.String(255), index=True)
    fqdn = db.Column(db.String(255))
    ip_addresses = db.Column(db.JSON, default=list, nullable=False)
    image_ref = db.Column(db.String(500))
    environment = db.Column(db.String(32))
    criticality = db.Column(db.String(16))
    description = db.Column(db.Text)
    tags = db.Column(db.JSON, default=list, nullable=False)
    # Cloud identity (AWS first-class): account, region, resource type
    # (e.g. AwsEcsService, AwsEcrContainerImage) and the ARN.
    cloud_provider = db.Column(db.String(32), index=True)
    cloud_account_id = db.Column(db.String(64), index=True)
    cloud_region = db.Column(db.String(32))
    cloud_resource_type = db.Column(db.String(120))
    cloud_resource_id = db.Column(db.String(1024))
    is_active = db.Column(db.Boolean, default=True, server_default=db.true(), nullable=False, index=True)
    last_seen_at = db.Column(TZDateTime)

    # Teams are isolated: every system belongs to exactly one.
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="RESTRICT"), nullable=False, index=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)

    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    updated_at = db.Column(
        TZDateTime,
        default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC),
        nullable=False,
    )

    team = db.relationship("Team", foreign_keys=[team_id])
    owner = db.relationship("User", foreign_keys=[owner_id])
    creator = db.relationship("User", foreign_keys=[created_by])
    deployments = db.relationship("SystemDeployment", back_populates="system", cascade="all, delete-orphan")
    findings = db.relationship("Finding", back_populates="system", cascade="all, delete-orphan", passive_deletes=True)


class SystemDeployment(db.Model):
    """A system runs a version of one of our apps."""

    __tablename__ = "system_deployments"
    __table_args__ = (
        db.UniqueConstraint("system_id", "product_version_id", name="uq_system_deployments_system_version"),
    )

    id = db.Column(db.Integer, primary_key=True)
    system_id = db.Column(db.Integer, db.ForeignKey("systems.id", ondelete="CASCADE"), nullable=False, index=True)
    product_version_id = db.Column(
        db.Integer, db.ForeignKey("product_versions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    notes = db.Column(db.Text)

    created_at = db.Column(TZDateTime, default=lambda: datetime.now(UTC), nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), index=True)

    system = db.relationship("System", back_populates="deployments")
    product_version = db.relationship("ProductVersion")


class SystemAlias(db.Model):
    """Import identifiers retained after consolidating a duplicate system."""

    __tablename__ = "system_aliases"
    team_id = db.Column(db.Integer, db.ForeignKey("teams.id", ondelete="CASCADE"), primary_key=True)
    system_type = db.Column(db.String(32), primary_key=True)
    identifier = db.Column(db.String(500), primary_key=True)
    system_id = db.Column(db.Integer, db.ForeignKey("systems.id", ondelete="CASCADE"), nullable=False, index=True)
