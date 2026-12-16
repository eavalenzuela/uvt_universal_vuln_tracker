import { requireAuth, requireRole } from "./guards.js";
import { LoginView } from "../views/login/loginView.js";
import { ForgotPasswordView } from "../views/login/forgotPasswordView.js";
import { ResetPasswordView } from "../views/login/resetPasswordView.js";
import { VerifyEmailView } from "../views/login/verifyEmailView.js";
import { SetupView } from "../views/login/setupView.js";
import { DashboardView } from "../views/dashboard/dashboardView.js";
import { CatalogView } from "../views/vulnerabilities/catalogView.js";
import { VulnDetailView } from "../views/vulnerabilities/vulnDetailView.js";
import { AdminUsersView } from "../views/admin/adminUsersView.js";
import { AdminLogsView } from "../views/admin/adminLogsView.js";
import { AdminPluginsView } from "../views/admin/adminPluginsView.js";
import { AdminNotificationRulesView } from "../views/admin/adminNotificationRulesView.js";
import { AdminNotificationDeliveryView } from "../views/admin/adminNotificationDeliveryView.js";
import { AdminApiTokensView } from "../views/admin/adminApiTokensView.js";
import { ReportsView } from "../views/reports/reportsView.js";
import { AdminTeamsView } from "../views/admin/adminTeamsView.js";
import { AdminBrandingView } from "../views/admin/adminBrandingView.js";
import { AdminSlaPolicyView } from "../views/admin/adminSlaPolicyView.js";
import { AdminWebhooksView } from "../views/admin/adminWebhooksView.js";
import { ProductsView } from "../views/products/productsView.js";
import { ProductComponentDiffView } from "../views/products/productComponentDiffView.js";
import { ProductDetailView } from "../views/products/productDetailView.js";
import { ProductDependencyGraphView } from "../views/products/productDependencyGraphView.js";
import { ControlsView } from "../views/controls/controlsView.js";
import { NotificationsView } from "../views/notifications/notificationsView.js";
import { SettingsView } from "../views/settings/settingsView.js";
import { FindingsView } from "../views/findings/findingsView.js";
import { FindingDetailView } from "../views/findings/findingDetailView.js";
import { SystemsView } from "../views/systems/systemsView.js";
import { SystemDetailView } from "../views/systems/systemDetailView.js";

export const ROUTES = [
  { path: "/login", view: LoginView, public: true },
  { path: "/forgot-password", view: ForgotPasswordView, public: true },
  { path: "/setup", view: SetupView, public: true },
  { path: "/reset-password/:token", view: ResetPasswordView, public: true },
  { path: "/verify-email/:token", view: VerifyEmailView, public: true },

  { path: "/", view: DashboardView, guard: () => requireAuth() },

  // Base list
  { path: "/vulnerabilities", view: CatalogView, guard: () => requireAuth() },

  { path: "/vulnerabilities/:id", view: VulnDetailView, guard: () => requireAuth() },

  // v4: findings (a vulnerability on a system) and the systems inventory.
  { path: "/findings", view: FindingsView, guard: () => requireAuth() },
  { path: "/findings/:id", view: FindingDetailView, guard: () => requireAuth() },
  { path: "/systems", view: SystemsView, guard: () => requireAuth() },
  { path: "/systems/:id", view: SystemDetailView, guard: () => requireAuth() },

  // placeholders for later:
  { path: "/controls", view: ControlsView, guard: () => requireAuth() },
  { path: "/products", view: ProductsView, guard: () => requireAuth() },
  { path: "/products/component-diff", view: ProductComponentDiffView, guard: () => requireAuth() },
  { path: "/products/:id", view: ProductDetailView, guard: () => requireAuth() },
  { path: "/products/:id/versions/:productVersionId/dependency-graph", view: ProductDependencyGraphView, guard: () => requireAuth() },
  { path: "/notifications", view: NotificationsView, guard: () => requireAuth() },
  { path: "/settings", view: SettingsView, guard: () => requireAuth() },
  // Reports are for everyone signed in: Viewers can download, Analysts and
  // Admins can also schedule. (This page used to be Admin-only.)
  { path: "/reports", view: ReportsView, guard: () => requireAuth() },

  { path: "/admin/users", view: AdminUsersView, guard: () => requireAuth() && requireRole("Admin") },
  { path: "/admin/logs", view: AdminLogsView, guard: () => requireAuth() && requireRole("Admin") },
  { path: "/admin/plugins", view: AdminPluginsView, guard: () => requireAuth() && requireRole("Admin") },
  { path: "/admin/notification-rules", view: AdminNotificationRulesView, guard: () => requireAuth() && requireRole("Admin") },
  { path: "/admin/notification-delivery", view: AdminNotificationDeliveryView, guard: () => requireAuth() && requireRole("Admin") },
  { path: "/admin/api-tokens", view: AdminApiTokensView, guard: () => requireAuth() },
  // Old address, kept so bookmarks still work.
  { path: "/admin/reports", view: () => { window.location.replace("#/reports"); return null; }, guard: () => requireAuth() },
  { path: "/admin/teams", view: AdminTeamsView, guard: () => requireAuth() && requireRole("Admin") },
  { path: "/admin/branding", view: AdminBrandingView, guard: () => requireAuth() && requireRole("Admin") },
  { path: "/admin/sla-policy", view: AdminSlaPolicyView, guard: () => requireAuth() && requireRole("Admin") },
  { path: "/admin/webhooks", view: AdminWebhooksView, guard: () => requireAuth() && requireRole("Admin") },
];
