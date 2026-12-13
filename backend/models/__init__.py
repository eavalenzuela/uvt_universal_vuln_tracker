"""Compatibility export layer for SQLAlchemy models."""

from .teams import (
    Team,
    UserTeam,
)

from .auth import (
    User,
    ApiToken,
    RefreshToken,
    AuditLog,
)

from .products import (
    Product,
    ProductOwner,
    ProductVersion,
    Control,
    ControlSource,
    ProductControl,
    SoftwareComponent,
    ComponentDependency,
)

from .vulnerabilities import (
    SavedVulnerabilityFilter,
    DashboardLayoutPreset,
    Vulnerability,
    VulnerabilityComment,
    VulnerabilityWatcher,
    VulnerabilityComponent,
    VulnerabilityVersion,
    AttackVector,
    TerminalImpact,
    VulnerabilityAttackVector,
    VulnerabilityTerminalImpact,
    VulnerabilitySource,
    SlaPolicy,
    VulnerabilityAttachment,
)

from .systems import (
    System,
    SystemDeployment,
)

from .findings import (
    Finding,
    FindingComment,
    FindingAttachment,
    FindingObservation,
)

from .notifications import (
    Notification,
    NotificationRule,
    NotificationDeliveryLog,
    NotificationDeliveryCheckpoint,
    FindingNotificationCheckpoint,
)

from .plugins import (
    PluginConfig,
    PluginRun,
    PluginRunArtifact,
    PluginRunArtifactLink,
    ExternalSourceState,
)

from .password_reset import (
    PasswordResetToken,
)

from .email_verification import (
    EmailVerificationToken,
)

from .reports import (
    ReportSchedule,
    ReportTemplate,
    ReportArtifact,
)

from .webhooks import (
    WebhookEndpoint,
    WebhookDeliveryLog,
)

from .user_preferences import (
    UserPreferences,
)

from .branding import (
    OrganizationBranding,
)

__all__ = [
    "System",
    "SystemDeployment",
    "Finding",
    "FindingComment",
    "FindingAttachment",
    "FindingObservation",
    "FindingNotificationCheckpoint",
    "Team",
    "UserTeam",
    "User",
    "ApiToken",
    "RefreshToken",
    "AuditLog",
    "Product",
    "ProductOwner",
    "ProductVersion",
    "Control",
    "ControlSource",
    "ProductControl",
    "SoftwareComponent",
    "ComponentDependency",
    "SavedVulnerabilityFilter",
    "DashboardLayoutPreset",
    "Vulnerability",
    "VulnerabilityComment",
    "VulnerabilityWatcher",
    "VulnerabilityComponent",
    "VulnerabilityVersion",
    "AttackVector",
    "TerminalImpact",
    "VulnerabilityAttackVector",
    "VulnerabilityTerminalImpact",
    "VulnerabilitySource",
    "SlaPolicy",
    "VulnerabilityAttachment",
    "Notification",
    "NotificationRule",
    "NotificationDeliveryLog",
    "NotificationDeliveryCheckpoint",
    "PluginConfig",
    "PluginRun",
    "PluginRunArtifact",
    "PluginRunArtifactLink",
    "ExternalSourceState",
    "PasswordResetToken",
    "EmailVerificationToken",
    "ReportSchedule",
    "ReportTemplate",
    "ReportArtifact",
    "WebhookEndpoint",
    "WebhookDeliveryLog",
    "UserPreferences",
    "OrganizationBranding",
]
