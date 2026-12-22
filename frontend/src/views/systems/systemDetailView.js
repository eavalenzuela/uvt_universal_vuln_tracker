// One system: what it is (including its cloud identity), what runs on it
// (product versions), and its findings.
import { el, setChildren } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { confirmModal, formModal } from "../../ui/components/modal.js";
import { createDataTable } from "../../ui/components/dataTable.js";
import { copyText } from "../../ui/dom/clipboard.js";
import { navigate } from "../../router/router.js";
import { getState } from "../../state/store.js";
import { canWrite } from "../../state/permissions.js";
import { addDeployment, deleteSystem, getSystem, mergeSystem, updateSystem, removeDeployment } from "../../api/systems.js";
import { createFinding, listFindings } from "../../api/findings.js";
import { listProductVersions } from "../../api/vulnerabilities.js";
import {
  capitalize,
  deploymentSyncSummary,
  findingsLink,
  formatDate,
  formatDateTime,
  kevBadge,
  packageLine,
  relativeTime,
  severityBadge,
  severityCounts,
  slaBadge,
  statusPill,
  systemTypeLabel,
} from "../../features/findings/findingShared.js";
import { systemDialog } from "./systemForm.js";

function facts(pairs) {
  return el("dl", { class: "facts" }, ...pairs.filter(([, v]) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && !v.length))
    .map(([label, value]) => el("div", {}, el("dt", { text: label }),
      el("dd", {}, value instanceof Node ? value : Array.isArray(value) ? value.join(", ") : String(value)))));
}

function card(title, ...children) {
  return el("section", { class: "card mt-12" }, title ? el("h2", { class: "mt-0 text-lg", text: title }) : null, ...children);
}

/** AWS console link for an ARN-identified resource we know how to address. */
export function awsConsoleLink(system) {
  const arn = system?.cloud_resource_id || "";
  const region = system?.cloud_region || (arn.split(":")[3] || "");
  if (!arn.startsWith("arn:aws") || !region) return null;
  const type = system.cloud_resource_type || "";
  const tail = arn.split(":").slice(5).join(":");
  if (type === "AwsEcsService") {
    const [, cluster, service] = tail.split("/");
    return `https://${region}.console.aws.amazon.com/ecs/v2/clusters/${encodeURIComponent(cluster)}/services/${encodeURIComponent(service)}?region=${region}`;
  }
  if (type === "AwsEc2Instance") {
    const instance = tail.split("/")[1];
    return `https://${region}.console.aws.amazon.com/ec2/home?region=${region}#InstanceDetails:instanceId=${encodeURIComponent(instance)}`;
  }
  if (type === "AwsLambdaFunction" || type === "AWS_LAMBDA_FUNCTION") {
    const fn = tail.split(":")[1];
    return `https://${region}.console.aws.amazon.com/lambda/home?region=${region}#/functions/${encodeURIComponent(fn)}`;
  }
  return null;
}

export async function SystemDetailView(params = {}) {
  const id = Number(params.id);
  const container = el("div", {}, el("p", { class: "muted", text: "Loading system…" }));
  if (!Number.isInteger(id) || id <= 0) return el("div", { class: "card" }, el("p", { text: "Invalid system id." }));
  const writable = canWrite(getState());
  let showResolved = false;

  async function render() {
    let s;
    let findings;
    try {
      [s, findings] = await Promise.all([
        getSystem(id),
        listFindings({ system_id: id, status: showResolved ? undefined : "Open,In Progress", sort: "severity", order: "desc", page_size: 100 }),
      ]);
    } catch (e) {
      setChildren(container, el("div", { class: "card" },
        el("h1", { class: "page-title", text: "System" }),
        el("p", { text: e?.status === 404 ? "This system does not exist, or it belongs to a team you are not in." : `Could not load the system: ${e?.message || "error"}` }),
        el("button", { class: "btn", type: "button", onClick: () => navigate("/systems") }, "All systems")));
      return;
    }

    async function edit() {
      const saved = await systemDialog(s);
      if (saved) { toast({ title: "System saved", variant: "success" }); await render(); }
    }
    async function lifecycle() {
      const action = s.is_active ? "Retire" : "Reactivate";
      if (!await confirmModal({ title: `${action} ${s.name}?`, confirmText: action,
        message: "Retirement hides a system from active inventory. Findings, history and import matching are preserved." })) return;
      try {
        await updateSystem(id, { is_active: !s.is_active });
        await render();
      } catch (e) {
        toast({ title: "Could not change lifecycle", message: e.message, variant: "error" });
      }
    }
    async function merge() {
      const values = await formModal({ title: "Merge duplicate system", confirmText: "Review merge",
        message: "Use the system ID shown on the Systems page. The destination must be active and share this team and type.",
        fields: [{ name: "target", label: "System ID to keep", type: "number", min: 1, required: true }] });
      if (!values) return;
      try {
        const target = await getSystem(Number(values.target));
        if (!await confirmModal({ title: `Merge ${s.name} (#${id}) into ${target.name} (#${target.id})?`,
          message: "This removes the duplicate system. The destination keeps its settings and receives the findings, deployments, import identifier, addresses and tags. Conflicting findings block the merge. This cannot be undone.",
          confirmText: "Merge systems", danger: true })) return;
        const result = await mergeSystem(id, target.id);
        navigate(`/systems/${result.id}`);
      } catch (e) {
        toast({ title: "Could not merge", message: e.message, variant: "error" });
      }
    }
    async function remove() {
      const n = s.open_total || 0;
      if (!(await confirmModal({ title: `Delete ${s.name}`,
        message: `Delete this system and all of its findings${n ? ` (${n} unresolved)` : ""}, with their comments and history? To keep the record, choose Retire.`,
        confirmText: "Delete system", danger: true }))) return;
      try {
        await deleteSystem(id);
        toast({ title: "System deleted", variant: "success" });
        navigate("/systems");
      } catch (e) {
        toast({ title: "Could not delete", message: e?.message || "", variant: "error" });
      }
    }
    async function recordFinding() {
      const values = await formModal({
        title: `Record a finding on ${s.name}`,
        message: "For something no scanner reports: a pentest result, a manual check. The vulnerability must already be in the catalog.",
        confirmText: "Record finding",
        fields: [
          { name: "cve_id", label: "CVE", required: true, placeholder: "CVE-2024-12345" },
          { name: "package_name", label: "Package", placeholder: "openssl" },
          { name: "installed_version", label: "Installed version" },
          { name: "fixed_version", label: "Fixed version" },
          { name: "location", label: "Location", placeholder: "tcp/443, /usr/lib/..., requirements.txt" },
          { name: "details", label: "Details", type: "textarea", rows: 4 },
        ],
        validate: (v) => (/^CVE-\d{4}-\d{4,}$/i.test(v.cve_id.trim()) ? null : "Enter a CVE id like CVE-2024-12345."),
        onSubmit: (v) => createFinding({
          system_id: id, cve_id: v.cve_id.trim().toUpperCase(),
          ...Object.fromEntries(["package_name", "installed_version", "fixed_version", "location", "details"]
            .map((k) => [k, v[k].trim()]).filter(([, x]) => x)),
        }),
      });
      if (values?.id) navigate(`/findings/${values.id}`);
    }
    async function deploy() {
      let versions = [];
      try {
        const res = await listProductVersions();
        versions = Array.isArray(res) ? res : res?.items || [];
      } catch { /* empty list below */ }
      const taken = new Set((s.deployments || []).map((d) => d.product_version_id));
      const options = versions.filter((v) => !taken.has(v.id)).map((v) => ({ value: v.id, label: `${v.product_name} ${v.version}` }));
      if (!options.length) { toast({ title: "No product versions to add", message: "Create a product version first, or all are already listed.", variant: "warning" }); return; }
      const values = await formModal({
        title: `What runs on ${s.name}`, confirmText: "Add",
        message: "Link a product version deployed here. Vulnerabilities marked as affecting that version become findings on this system, and its per-product SLA overrides apply.",
        fields: [{ name: "pv", label: "Product version", type: "select", options, value: options[0].value }],
        onSubmit: (v) => addDeployment(id, Number(v.pv)),
      });
      if (values) {
        const summary = deploymentSyncSummary(values);  // the API's reply
        if (summary) toast({ title: "Findings updated", message: summary, variant: "success" });
        await render();
      }
    }
    async function undeploy(d) {
      if (!(await confirmModal({ title: "Remove deployment", message: `${d.product_name} ${d.version} no longer runs on ${s.name}? Findings it brought to this system are resolved.`, confirmText: "Remove", danger: true }))) return;
      try {
        const summary = deploymentSyncSummary(await removeDeployment(id, d.id));
        if (summary) toast({ title: "Findings updated", message: summary, variant: "success" });
      } catch (e) { toast({ title: "Could not remove", message: e?.message || "", variant: "error" }); }
      await render();
    }

    const consoleUrl = awsConsoleLink(s);
    const arnBlock = s.cloud_resource_id
      ? el("div", { class: "mt-12" },
          el("div", { class: "text-label", text: "Resource" }),
          el("code", { class: "text-sm code-wrap", text: s.cloud_resource_id }),
          el("div", { class: "row gap-8 items-center mt-8" },
            el("button", { class: "btn btn-sm", type: "button", "aria-label": "Copy resource ID",
              onClick: () => copyText(s.cloud_resource_id).then(() => toast({ title: "Copied", variant: "success" })) }, "Copy"),
            consoleUrl ? el("a", { href: consoleUrl, target: "_blank", rel: "noopener noreferrer", text: "Open in AWS console ↗" }) : null))
      : null;

    const rows = findings?.items || [];
    const findingsTable = createDataTable({
      density: "compact",
      rows,
      onRowClick: (f) => navigate(`/findings/${f.id}`),
      emptyText: showResolved ? "No findings recorded on this system." : "No unresolved findings on this system.",
      columns: [
        { key: "severity", label: "Severity", sortable: false, render: (f) => severityBadge(f.severity) },
        { key: "cve", label: "Vulnerability", sortable: false, render: (f) => el("div", { class: "flex-col-2" },
          el("a", { href: `#/findings/${f.id}`, class: "font-semibold", text: f.vulnerability?.cve_id || f.vulnerability?.title, onClick: (e) => e.stopPropagation() }),
          f.vulnerability?.cve_id ? el("span", { class: "muted text-truncate", text: f.vulnerability.title || "" }) : null,
          el("span", { class: "row gap-4" }, kevBadge(f.vulnerability))) },
        { key: "package", label: "Package", sortable: false, render: (f) => el("span", { class: "text-mono text-sm", text: packageLine(f) }) },
        { key: "status", label: "Status", sortable: false, render: (f) => statusPill(f.status) },
        { key: "sla", label: "SLA", sortable: false, render: (f) => el("div", { class: "flex-col-2" },
          el("span", { class: "row gap-4" }, slaBadge(f.sla_state)),
          el("span", { class: "muted", text: f.sla_due_at ? formatDate(f.sla_due_at) : "" })) },
        { key: "assignee", label: "Assignee", sortable: false, render: (f) => f.assignee?.username || "-" },
        { key: "last_seen", label: "Last seen", sortable: false, render: (f) => relativeTime(f.last_seen_at) },
      ],
    });
    const toggle = el("label", { class: "label-row" },
      el("input", { type: "checkbox", checked: showResolved ? "checked" : null, onChange: (e) => { showResolved = e.target.checked; render(); } }),
      el("span", { text: "Include resolved and closed" }));

    setChildren(container, 
      el("div", { class: "row flex-between items-center flex-wrap gap-8" },
        el("div", {},
          el("p", { class: "muted mt-0 mb-0" }, el("a", { href: "#/systems", text: "Systems" })),
          el("h1", { class: "page-title", text: s.name }),
          el("p", { class: "muted mt-0", text: [systemTypeLabel(s.system_type), capitalize(s.environment), s.criticality ? `${s.criticality} criticality` : null,
            s.is_active ? null : "retired", s.team_name ? `team ${s.team_name}` : null].filter(Boolean).join(" · ") })),
        writable ? el("div", { class: "row gap-8" },
          el("button", { class: "btn", type: "button", onClick: recordFinding }, "Record finding…"),
          el("button", { class: "btn", type: "button", onClick: edit }, "Edit"),
          el("button", { class: "btn", type: "button", onClick: lifecycle }, s.is_active ? "Retire" : "Reactivate"),
          el("button", { class: "btn", type: "button", onClick: merge }, "Merge…"),
          el("button", { class: "btn danger", type: "button", onClick: remove }, "Delete")) : null),
      el("div", { class: "card row gap-12 items-center flex-wrap" },
        el("span", { class: "font-semibold", text: `${s.open_total || 0} unresolved` }),
        severityCounts(s.open_by_severity, { link: (sev) => findingsLink({ system_id: String(id), severity: sev }) }),
        el("a", { href: `#${findingsLink({ system_id: String(id) })}`, text: "Open in Findings →" })),
      el("div", { class: "grid-2-col" },
        card("Identity", facts([
          ["Matching key", el("code", { class: "text-sm", text: s.identifier || "-" })],
          ["Hostname", s.hostname],
          ["FQDN", s.fqdn],
          ["IP addresses", s.ip_addresses],
          ["Image", s.image_ref],
          ["Tags", s.tags],
          ["Owner", s.owner?.username],
          ["Last seen by a scan", s.last_seen_at ? `${formatDateTime(s.last_seen_at)} (${relativeTime(s.last_seen_at)})` : "Never"],
          ["Added", formatDate(s.created_at)],
        ]), s.description ? el("p", { class: "text-pre-wrap mt-8", text: s.description }) : null),
        s.cloud_provider
          ? card("Cloud", facts([
              ["Provider", s.cloud_provider.toUpperCase()],
              ["Account", s.cloud_account_id],
              ["Region", s.cloud_region],
              ["Resource type", s.cloud_resource_type],
            ]), arnBlock)
          : card("Runs", deploymentsList()),
      ),
      s.cloud_provider ? card("Runs", deploymentsList()) : null,
      card(null,
        el("div", { class: "row flex-between items-center flex-wrap gap-8" },
          el("h2", { class: "mt-0 text-lg", text: `Findings${rows.length ? ` (${findings.total})` : ""}` }), toggle),
        findingsTable,
        findings?.total > rows.length ? el("p", { class: "muted mt-8" }, `Showing ${rows.length} of ${findings.total}. `,
          el("a", { href: `#${findingsLink({ system_id: String(id), status: showResolved ? "all" : "Open,In Progress" })}`, text: "See all in Findings" })) : null),
    );

    function deploymentsList() {
      const deps = s.deployments || [];
      return el("div", {},
        deps.length
          ? el("ul", { class: "plain-list" }, ...deps.map((d) => el("li", { class: "row gap-8 items-center" },
              el("a", { href: `#/products/${d.product_id}`, text: `${d.product_name} ${d.version}` }),
              writable ? el("button", { class: "btn btn-sm", type: "button", "aria-label": `Remove ${d.product_name} ${d.version}`, onClick: () => undeploy(d) }, "Remove") : null)))
          : el("p", { class: "muted", text: "No product versions linked." }),
        writable ? el("button", { class: "btn btn-sm mt-8", type: "button", onClick: deploy }, "Add product version…") : null);
    }
  }

  await render();
  return container;
}
