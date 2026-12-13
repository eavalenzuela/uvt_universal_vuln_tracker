import { el } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { confirmModal, formModal, infoModal } from "../../ui/components/modal.js";
import { createDataTable } from "../../ui/components/dataTable.js";
import { copyText } from "../../ui/dom/clipboard.js";
import { CONFIG } from "../../config.js";
import {
  createWebhook,
  deleteWebhook,
  listWebhookDeliveries,
  listWebhooks,
  rotateWebhookSecret,
  updateWebhook,
} from "../../api/webhooks.js";
import { listProductVersions } from "../../api/vulnerabilities.js";
import { listSystems } from "../../api/systems.js";

const SOURCE_TYPES = [
  { value: "generic", label: "Generic JSON" },
  { value: "github", label: "GitHub code scanning" },
  { value: "dependabot", label: "Dependabot" },
  { value: "trivy", label: "Trivy" },
  { value: "aws_securityhub", label: "AWS Security Hub (ASFF / EventBridge)" },
  { value: "aws_inspector", label: "Amazon Inspector / ECR enhanced scan" },
  { value: "aws_ecr", label: "Amazon ECR basic scan" },
  { value: "aws_guardduty", label: "Amazon GuardDuty (EventBridge)" },
  // Kept for endpoints created before v4.2.0; no longer offered (their
  // exports are XML/CSV, so use Import scan results instead).
  { value: "nessus", label: "Nessus (unsupported)", legacy: true },
  { value: "qualys", label: "Qualys (unsupported)", legacy: true },
];
const labelOf = (value) => SOURCE_TYPES.find((s) => s.value === value)?.label || value;

function fmtDateTime(iso) {
  if (!iso) return "Never";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function ingestUrl(path) {
  const base = CONFIG.API_BASE || window.location.origin;
  return `${base}${path}`;
}

/** Shell example that signs exactly the way the ingest endpoint verifies. */
export function signingExample(url, secret) {
  return [
    `URL='${url}'`,
    `SECRET='${secret}'`,
    `BODY='{"vulnerabilities": []}'   # your scanner's JSON`,
    "TS=$(date +%s)",
    "KEY=$(printf %s \"$SECRET\" | sha256sum | cut -d' ' -f1)",
    "SIG=$(printf '%s.%s' \"$TS\" \"$BODY\" | openssl dgst -sha256 -hmac \"$KEY\" | sed 's/^.* //')",
    "curl -sS -X POST \"$URL\" -H 'Content-Type: application/json' \\",
    "  -H \"X-UVT-Timestamp: $TS\" -H \"X-UVT-Signature: sha256=$SIG\" --data \"$BODY\"",
  ].join("\n");
}

function copyRow(label, value) {
  const input = el("input", { class: "input text-mono w-full", readonly: "true", value, "aria-label": label });
  const btn = el("button", { class: "btn btn-sm", type: "button" }, "Copy");
  btn.addEventListener("click", async () => {
    try {
      await copyText(value);
      toast({ title: "Copied", message: `${label} copied.`, variant: "success" });
    } catch {
      toast({ title: "Copy failed", message: "Select the text and copy it by hand.", variant: "error" });
    }
  });
  return el("div", { class: "flex-col-4" }, el("span", { class: "muted", text: label }), el("div", { class: "row gap-6" }, input, btn));
}

export const AUTH_MODES = [
  { value: "hmac", label: "Signed requests (HMAC, recommended)" },
  { value: "api_key", label: "Static key header (for Amazon EventBridge)" },
];

/** EventBridge rule patterns for the AWS sender formats. */
export const EVENTBRIDGE_PATTERNS = {
  aws_guardduty: { source: ["aws.guardduty"], "detail-type": ["GuardDuty Finding"] },
  aws_securityhub: { source: ["aws.securityhub"], "detail-type": ["Security Hub Findings - Imported"] },
  aws_inspector: { source: ["aws.inspector2"], "detail-type": ["Inspector2 Finding"] },
};

/** Step-by-step EventBridge API destination setup for a static-key endpoint. */
export function eventBridgeSteps(url, sourceType) {
  const pattern = EVENTBRIDGE_PATTERNS[sourceType];
  return [
    "1. EventBridge → Integration → Connections → Create connection:",
    "   Authorization type API Key; API key name X-UVT-Webhook-Key; value = the secret above.",
    `2. API destinations → Create: endpoint ${url}, method POST, that connection.`,
    "3. Rules → Create rule on the default event bus (in each region you use), event pattern:",
    `   ${pattern ? JSON.stringify(pattern) : "(match the events this endpoint's format expects)"}`,
    "   Target: the API destination; leave the input as the matched event.",
    "Events older than 24 hours are refused, so a captured event cannot be replayed later.",
  ].join("\n");
}

function showSecret(endpoint, { rotated = false } = {}) {
  const url = ingestUrl(endpoint.ingest_url || `/api/webhooks/ingest/${endpoint.id}`);
  const staticKey = endpoint.auth_mode === "api_key";
  const example = staticKey ? eventBridgeSteps(url, endpoint.source_type) : signingExample(url, endpoint.secret);
  return infoModal({
    title: rotated ? `New secret for "${endpoint.name}"` : `Webhook "${endpoint.name}" created`,
    wide: true,
    closeText: "I have saved the secret",
    body: [
      el("p", { class: "risk-banner", role: "alert" },
        "This secret is shown once. Store it in the sending system now; it cannot be retrieved later",
        rotated ? ", and the old secret has stopped working." : "."),
      copyRow("Ingest URL", url),
      copyRow("Secret", endpoint.secret),
      el("details", { open: staticKey ? "" : null },
        el("summary", {}, staticKey ? "Connect Amazon EventBridge" : "How to sign requests"),
        el("p", { class: "muted", text: staticKey
          ? "Senders put the secret in an X-UVT-Webhook-Key header (or Authorization: Bearer). Keep the URL and secret private: anyone holding both can post findings."
          : "Send X-UVT-Timestamp (unix seconds) and X-UVT-Signature: sha256=<hex>, an HMAC-SHA256 of “<timestamp>.<raw body>” keyed with sha256(secret) in lowercase hex. Requests more than 5 minutes off server time are refused." }),
        el("pre", { class: staticKey ? "code-block code-block-wrap" : "code-block" }, example),
        el("div", { class: "row" }, el("button", {
          class: "btn btn-sm", type: "button",
          onclick: () => copyText(example).then(() => toast({ title: "Copied", message: "Example copied.", variant: "success" })),
        }, "Copy example")),
      ),
    ],
  });
}

async function showDeliveries(endpoint) {
  let rows = [];
  try {
    rows = (await listWebhookDeliveries(endpoint.id))?.items || [];
  } catch (e) {
    toast({ title: "Failed to load deliveries", message: e?.message || "Request failed", variant: "error" });
    return;
  }
  const statusCls = { accepted: "badge-low", success: "badge-low", rejected: "badge-critical", error: "badge-high" };
  await infoModal({
    title: `Recent deliveries: ${endpoint.name}`,
    wide: true,
    body: createDataTable({
      density: "compact",
      columns: [
        { key: "created_at", label: "When", sortable: false, render: (r) => fmtDateTime(r.created_at) },
        { key: "status", label: "Result", sortable: false, render: (r) => el("span", { class: `badge ${statusCls[r.status] || "badge-none"}` }, `${r.status} (${r.status_code})`) },
        { key: "vulnerabilities_ingested", label: "Findings", sortable: false },
        { key: "error_message", label: "Error", sortable: false, render: (r) => r.error_message || "" },
        { key: "client_ip", label: "From", sortable: false },
      ],
      rows,
      emptyText: "Nothing received yet.",
    }),
  });
}

/** Admin page for inbound scanner webhooks (API existed, no screen). */
export async function AdminWebhooksView() {
  let versions = [];
  try {
    const res = await listProductVersions({ includeInactive: true });
    versions = Array.isArray(res) ? res : res?.items || [];
  } catch {
    // Non-fatal: endpoints can still be created without a target version.
  }
  const versionLabel = (id) => {
    const v = versions.find((x) => x.id === id);
    return v ? `${v.product_name} ${v.version}` : id ? `Version #${id}` : "Not set";
  };
  const versionOptions = [{ value: "", label: "Not set (payload decides)" }, ...versions.map((v) => ({ value: v.id, label: `${v.product_name} ${v.version}` }))];
  let systems = [];
  try {
    systems = (await listSystems())?.items || [];
  } catch {
    // Non-fatal: without a target system each result's own asset decides.
  }
  const systemLabel = (id) => systems.find((s) => s.id === id)?.name || (id ? `System #${id}` : null);

  const tableWrap = el("div", { class: "mt-8" });

  async function editEndpoint(endpoint = null) {
    const fields = [
      { name: "name", label: "Name", required: true, value: endpoint?.name || "", placeholder: "e.g. CI Trivy scan" },
    ];
    if (!endpoint) {
      fields.push({
        name: "source_type", label: "Sender format", type: "select", value: "generic",
        options: SOURCE_TYPES.filter((s) => !s.legacy),
      });
    }
    fields.push({
      name: "auth_mode", label: "Authentication", type: "select", options: AUTH_MODES,
      value: endpoint?.auth_mode || "hmac",
      help: "EventBridge API destinations cannot sign each request; use the static key for them.",
    });
    // An endpoint's findings stay in its team, so only that team's systems.
    const teamSystems = endpoint ? systems.filter((s) => s.team_id === endpoint.team_id) : systems;
    fields.push({
      name: "system_id", label: "Systems", type: "select", value: endpoint?.system_id ?? "",
      options: [
        { value: "", label: "From each payload (match or create)" },
        ...teamSystems.map((s) => ({ value: s.id, label: `All findings on: ${s.name}${s.team_name ? ` (${s.team_name})` : ""}` })),
      ],
      help: "Hosts, images and AWS resources named in the payload become systems in the endpoint's team.",
    });
    fields.push({
      name: "product_version_id", label: "Also list vulnerabilities on", type: "select", options: versionOptions,
      value: endpoint?.product_version_id ?? "",
    });
    const values = await formModal({
      title: endpoint ? `Edit "${endpoint.name}"` : "New webhook",
      message: endpoint ? "" : "Scanners and CI jobs post findings to this endpoint. You will get the URL and secret next.",
      confirmText: endpoint ? "Save" : "Create",
      fields,
    });
    if (!values) return;
    const payload = {
      name: values.name.trim(),
      product_version_id: values.product_version_id ? Number(values.product_version_id) : null,
      system_id: values.system_id ? Number(values.system_id) : null,
      auth_mode: values.auth_mode,
    };
    if (!endpoint && payload.system_id) {
      // A new endpoint belongs to the chosen system's team.
      payload.team_id = systems.find((s) => s.id === payload.system_id)?.team_id ?? undefined;
    }
    try {
      if (endpoint) {
        await updateWebhook(endpoint.id, payload);
        toast({ title: "Webhook saved", variant: "success" });
      } else {
        const created = await createWebhook({ ...payload, source_type: values.source_type });
        await refresh();
        await showSecret(created);
      }
      await refresh();
    } catch (e) {
      toast({ title: "Save failed", message: e?.message || "Unable to save the webhook", variant: "error" });
    }
  }

  async function toggle(endpoint) {
    try {
      await updateWebhook(endpoint.id, { is_enabled: !endpoint.is_enabled });
      toast({ title: endpoint.is_enabled ? "Webhook disabled" : "Webhook enabled", variant: "success" });
      await refresh();
    } catch (e) {
      toast({ title: "Update failed", message: e?.message || "Request failed", variant: "error" });
    }
  }

  async function rotate(endpoint) {
    const ok = await confirmModal({
      title: "Rotate secret",
      message: `Issue a new secret for "${endpoint.name}"? The current secret stops working immediately, so update the sender straight away.`,
      confirmText: "Rotate",
      danger: true,
    });
    if (!ok) return;
    try {
      const res = await rotateWebhookSecret(endpoint.id);
      await showSecret(res, { rotated: true });
    } catch (e) {
      toast({ title: "Rotate failed", message: e?.message || "Request failed", variant: "error" });
    }
  }

  async function remove(endpoint) {
    const ok = await confirmModal({
      title: "Delete webhook",
      message: `Delete "${endpoint.name}"? Senders using it will get 404s. Findings it already created are kept.`,
      confirmText: "Delete",
      danger: true,
    });
    if (!ok) return;
    try {
      await deleteWebhook(endpoint.id);
      toast({ title: "Webhook deleted", variant: "success" });
      await refresh();
    } catch (e) {
      toast({ title: "Delete failed", message: e?.message || "Request failed", variant: "error" });
    }
  }

  async function refresh() {
    let rows = [];
    try {
      rows = (await listWebhooks())?.items || [];
    } catch (e) {
      toast({ title: "Failed to load webhooks", message: e?.message || "Request failed", variant: "error" });
    }
    tableWrap.innerHTML = "";
    tableWrap.appendChild(createDataTable({
      columns: [
        { key: "name", label: "Name", sortable: false, render: (w) => el("strong", { text: w.name }) },
        {
          key: "source_type", label: "Format", sortable: false,
          render: (w) => el("div", { class: "flex-col-4" }, el("span", { text: labelOf(w.source_type) }),
            w.auth_mode === "api_key" ? el("span", { class: "muted", text: "Static key" }) : null),
        },
        {
          key: "system_id", label: "Findings go to", sortable: false,
          render: (w) => el("div", { class: "flex-col-4" },
            el("span", { text: systemLabel(w.system_id) || "Systems in the payload" }),
            w.product_version_id ? el("span", { class: "muted", text: `Version: ${versionLabel(w.product_version_id)}` }) : null),
        },
        {
          key: "is_enabled", label: "Status", sortable: false,
          render: (w) => el("span", { class: `badge ${w.is_enabled ? "badge-low" : "badge-none"}` }, w.is_enabled ? "Enabled" : "Disabled"),
        },
        {
          key: "delivery_count", label: "Received", sortable: false,
          render: (w) => el("div", { class: "flex-col-4" },
            el("span", { text: `${w.delivery_count || 0} ok · ${w.failure_count || 0} failed` }),
            el("span", { class: "muted", text: `Last: ${fmtDateTime(w.last_delivery_at)}` })),
        },
      ],
      rows,
      emptyText: "No webhooks yet. Create one to let a scanner or CI job push findings.",
      rowActions: (w) => el("div", { class: "row gap-6 flex-wrap" },
        el("button", { class: "btn btn-sm", type: "button", onclick: () => showDeliveries(w) }, "Deliveries"),
        el("button", { class: "btn btn-sm", type: "button", onclick: () => editEndpoint(w) }, "Edit"),
        el("button", { class: "btn btn-sm", type: "button", onclick: () => toggle(w) }, w.is_enabled ? "Disable" : "Enable"),
        el("button", { class: "btn btn-sm", type: "button", onclick: () => rotate(w) }, "Rotate secret"),
        el("button", { class: "btn btn-sm", type: "button", onclick: () => remove(w) }, "Delete"),
      ),
    }));
  }

  await refresh();

  return el("div", { class: "flex-col-12" },
    el("div", { class: "card" },
      el("div", { class: "page-header" },
        el("div", { class: "flex-col" },
          el("h1", { class: "page-title", text: "Webhooks" }),
          el("p", { class: "muted", text: "Inbound endpoints that scanners and CI jobs post findings to, signed with a per-endpoint secret." }),
        ),
        el("div", { class: "page-header-actions" },
          el("button", { class: "btn primary", type: "button", onclick: () => editEndpoint() }, "New webhook")),
      ),
    ),
    el("section", { class: "card" }, tableWrap),
  );
}
