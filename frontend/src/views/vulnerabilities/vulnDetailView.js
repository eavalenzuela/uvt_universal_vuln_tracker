// One catalog entry (v4): what the vulnerability is, where it is on your
// systems (findings), and which of your app versions it affects. Status,
// assignee, SLA and risk decisions live on each finding, not here.
import { el, setChildren } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { confirmModal, formModal, promptModal } from "../../ui/components/modal.js";
import { createDataTable } from "../../ui/components/dataTable.js";
import { withLoading } from "../../ui/components/loading.js";
import { navigate } from "../../router/router.js";
import { getState } from "../../state/store.js";
import { canWrite } from "../../state/permissions.js";
import { actionLabel, changesFromAudit, describeChange } from "../../features/vulnerabilities/view/historyFormat.js";
import { renderVersionsSection } from "../../features/vulnerabilities/view/vulnVersions.js";
import { renderAttackVectorsSection } from "../../features/vulnerabilities/view/vulnAttackVectors.js";
import { renderTerminalImpactsSection } from "../../features/vulnerabilities/view/vulnTerminalImpacts.js";
import {
  SEVERITIES,
  findingsLink,
  formatDate,
  formatDateTime,
  kevBadge,
  packageLine,
  relativeTime,
  severityBadge,
  slaBadge,
  statusPill,
  systemTypeLabel,
} from "../../features/findings/findingShared.js";
import { listFindings } from "../../api/findings.js";
import {
  createVulnerabilityComment,
  deleteVulnerabilityComment,
  enrichVulnerability,
  getVulnerability,
  listVulnerabilityActivity,
  listVulnerabilityComments,
  listVulnerabilityWatchers,
  unwatchVulnerability,
  updateVulnerability,
  updateVulnerabilityComment,
  watchVulnerability,
} from "../../api/vulnerabilities.js";
import { formatEpss } from "./catalogView.js";

function card(title, ...children) {
  return el("section", { class: "card mt-12" }, title ? el("h2", { class: "mt-0 text-lg", text: title }) : null, ...children);
}

function facts(pairs) {
  return el("dl", { class: "facts" }, ...pairs.filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([label, value]) => el("div", {}, el("dt", { text: label }), el("dd", {}, value instanceof Node ? value : String(value)))));
}

/** Reference URLs from strings or {url} objects; only http(s) are linkable
 * (a feed could carry "javascript:" or data: URLs). */
export function referenceUrls(refs) {
  return (refs || []).map((r) => (typeof r === "string" ? r : r?.url)).filter(Boolean)
    .map((url) => ({ url: String(url), linkable: /^https?:\/\//i.test(String(url)) }));
}

function referenceLinks(refs) {
  return referenceUrls(refs).map(({ url, linkable }) => (linkable
    ? el("a", { href: url, target: "_blank", rel: "noopener noreferrer", class: "text-truncate", text: url })
    : el("span", { class: "text-truncate", text: url })));
}

// created_at and updated_at are stamped separately on insert, so a new note's
// differ by microseconds; only a later save counts as an edit.
function wasEdited(note) {
  if (!note.updated_at || !note.created_at) return false;
  return new Date(note.updated_at) - new Date(note.created_at) > 2000;
}

export async function VulnDetailView(params = {}) {
  const vulnId = Number(params?.id);
  if (!Number.isInteger(vulnId) || vulnId <= 0) {
    return el("div", { class: "card" }, el("h1", { class: "page-title", text: "Vulnerability" }), el("p", { text: "Invalid vulnerability id." }));
  }
  const state = getState();
  const currentUser = state?.session?.user;
  const writable = canWrite(state);
  const container = el("div", {}, el("p", { class: "muted", text: "Loading vulnerability…" }));
  let showResolved = false;

  async function render() {
    let vuln;
    let findings;
    let activity;
    let comments;
    let watchers;
    try {
      [vuln, findings, activity, comments, watchers] = await Promise.all([
        getVulnerability(vulnId),
        listFindings({ vulnerability_id: vulnId, status: showResolved ? undefined : "Open,In Progress", sort: "severity", order: "desc", page_size: 100 })
          .catch(() => ({ items: [], total: 0 })),
        listVulnerabilityActivity(vulnId).catch(() => []),
        listVulnerabilityComments(vulnId).catch(() => []),
        listVulnerabilityWatchers(vulnId).catch(() => []),
      ]);
    } catch (e) {
      setChildren(container, el("div", { class: "card" },
        el("h1", { class: "page-title", text: "Vulnerability" }),
        el("p", { text: e?.status === 404 ? "This vulnerability does not exist, or you cannot see it." : `Could not load it: ${e?.message || "error"}` }),
        el("button", { class: "btn", type: "button", onClick: () => navigate("/vulnerabilities") }, "Back to the catalog")));
      return;
    }
    // Facts of a shared CVE: Admins only; a team advisory: its Analysts too
    // (v4.7.1). Refreshing from the feeds, app-version links and notes stay
    // open to every Analyst.
    const canEdit = Boolean(vuln.can_edit);
    const stats = vuln.findings || { open_findings: 0, total_findings: 0, affected_systems: 0 };
    const affectedVersions = (vuln.affected_versions || []).filter((m) => m.affected);

    async function editFacts() {
      const saved = await formModal({
        title: `Edit ${vuln.cve_id || "vulnerability"}`,
        message: vuln.cve_id ? "Feeds refresh these facts; an edit here is overwritten by the next NVD update unless the field is empty there." : "",
        confirmText: "Save",
        fields: [
          { name: "title", label: "Title", required: true, value: vuln.title || "" },
          { name: "severity", label: "Severity", type: "select", value: vuln.severity, options: SEVERITIES.map((s) => ({ value: s, label: s })),
            help: "The vulnerability's own severity. Override it for one system on that finding instead." },
          { name: "cvss_score", label: "CVSS score", value: vuln.cvss_score ?? "", placeholder: "0.0 - 10.0" },
          { name: "cvss_vector", label: "CVSS vector", value: vuln.cvss_vector || "" },
          { name: "cwe_id", label: "CWE", value: vuln.cwe_id || "", placeholder: "CWE-79" },
          { name: "published_date", label: "Published", type: "date", value: (vuln.published_date || "").slice(0, 10) },
          { name: "description", label: "Description", type: "textarea", rows: 6, value: vuln.description || "" },
        ],
        validate: (v) => {
          if (v.cvss_score.trim() && !(Number(v.cvss_score) >= 0 && Number(v.cvss_score) <= 10)) return "CVSS is a number from 0 to 10.";
          return v.title.trim() ? null : "Give it a title.";
        },
        onSubmit: (v) => updateVulnerability(vulnId, {
          title: v.title.trim(), severity: v.severity, description: v.description.trim() || null,
          cvss_score: v.cvss_score.trim() ? Number(v.cvss_score) : null, cvss_vector: v.cvss_vector.trim() || null,
          cwe_id: v.cwe_id.trim() || null, published_date: v.published_date || null,
        }),
      });
      if (saved) { toast({ title: "Saved", variant: "success" }); await render(); }
    }

    const refresh = withLoading(async () => {
      try {
        await enrichVulnerability(vulnId);
        toast({ title: "Facts refreshed", variant: "success" });
      } catch (e) {
        toast({ title: "Could not refresh", message: e?.message || "", variant: "error" });
      }
      await render();
    }, { loadingText: "Refreshing…" });

    const isWatching = watchers.some((w) => w.user_id === currentUser?.id);
    const watchBtn = writable ? el("button", { class: "btn", type: "button", title: "Get notified when this vulnerability changes",
      onClick: withLoading(async () => {
        if (isWatching) await unwatchVulnerability(vulnId, currentUser.id);
        else await watchVulnerability(vulnId);
        await render();
      }) }, isWatching ? "Unwatch" : "Watch") : null;

    // --- findings on your systems ---
    const rows = findings?.items || [];
    const findingsTable = createDataTable({
      density: "compact",
      rows,
      onRowClick: (f) => navigate(`/findings/${f.id}`),
      emptyText: showResolved ? "No findings for this vulnerability on your systems." : "Not open on any of your systems.",
      columns: [
        { key: "system", label: "System", sortable: false, render: (f) => el("div", { class: "flex-col-2" },
          el("a", { href: `#/findings/${f.id}`, class: "font-semibold", text: f.system?.name || `System ${f.system_id}`, onClick: (e) => e.stopPropagation() }),
          el("span", { class: "muted text-sm", text: [systemTypeLabel(f.system?.system_type), f.system?.environment].filter(Boolean).join(" · ") })) },
        { key: "severity", label: "Severity", sortable: false, render: (f) => severityBadge(f.severity) },
        { key: "package", label: "Package", sortable: false, render: (f) => el("span", { class: "text-mono text-sm", text: packageLine(f) }) },
        { key: "status", label: "Status", sortable: false, render: (f) => statusPill(f.status) },
        { key: "sla", label: "SLA", sortable: false, render: (f) => el("div", { class: "flex-col-2" }, slaBadge(f.sla_state),
          el("span", { class: "muted", text: f.sla_due_at ? formatDate(f.sla_due_at) : "" })) },
        { key: "assignee", label: "Assignee", sortable: false, render: (f) => f.assignee?.username || "-" },
        { key: "last_seen", label: "Last seen", sortable: false, render: (f) => relativeTime(f.last_seen_at) },
      ],
    });
    const toggle = el("label", { class: "label-row" },
      el("input", { type: "checkbox", checked: showResolved ? "checked" : null, onChange: (e) => { showResolved = e.target.checked; render(); } }),
      el("span", { text: "Include resolved and closed" }));

    // --- notes (catalog-level comments) ---
    const commentInput = el("textarea", { class: "input", rows: 3, "aria-label": "New note",
      placeholder: "Something your team should know about this vulnerability. Mention teammates with @username." });
    const myTeams = state?.session?.teams || [];
    const notes = el("div", { class: "flex-col-8" },
      ...(comments || []).map((c) => {
        const mine = currentUser && (currentUser.role === "Admin" || currentUser.id === c.author_id);
        return el("div", { class: "detail-border p-10" },
          el("div", { class: "row gap-8 items-center" },
            el("span", { class: "font-semibold", text: c.author?.username || `User ${c.author_id}` }),
            c.team_name && (currentUser?.role === "Admin" || myTeams.length > 1) ? el("span", { class: "badge", text: c.team_name }) : null,
            el("span", { class: "muted", text: `${formatDateTime(c.created_at)}${wasEdited(c) ? " (edited)" : ""}` }),
            mine ? el("button", { class: "btn btn-sm", type: "button", onClick: async () => {
              const body = await promptModal({ title: "Edit note", defaultValue: c.body || "", inputLabel: "Note" });
              if (body === null) return;
              await updateVulnerabilityComment(vulnId, c.id, body);
              await render();
            } }, "Edit") : null,
            mine ? el("button", { class: "btn btn-sm", type: "button", onClick: async () => {
              if (!(await confirmModal({ title: "Delete note", message: "Delete this note?", confirmText: "Delete", danger: true }))) return;
              await deleteVulnerabilityComment(vulnId, c.id);
              await render();
            } }, "Delete") : null),
          el("div", { class: "text-pre-wrap mt-8", text: c.body || "" }));
      }),
      writable ? el("div", { class: "flex-col-8" }, commentInput,
        el("div", {}, el("button", { class: "btn", type: "button", onClick: withLoading(async () => {
          const body = commentInput.value.trim();
          if (!body) return;
          await createVulnerabilityComment(vulnId, body);
          await render();
        }, { loadingText: "Posting…" }) }, "Add note"))) : null);

    const refs = referenceLinks(vuln.references_json);
    const title = vuln.cve_id || vuln.title || `Vulnerability ${vuln.id}`;

    setChildren(container, 
      el("div", { class: "row flex-between items-center flex-wrap gap-8" },
        el("div", {},
          el("p", { class: "muted mt-0 mb-0" }, el("a", { href: "#/vulnerabilities", text: "Vulnerabilities" })),
          el("h1", { class: "page-title", text: title }),
          vuln.cve_id && vuln.title ? el("p", { class: "muted mt-0", text: vuln.title }) : null),
        el("div", { class: "row gap-8" },
          watchBtn,
          writable && vuln.cve_id ? el("button", { class: "btn", type: "button", onClick: refresh, title: "Fetch the latest from NVD, EPSS and KEV" }, "Refresh facts") : null,
          canEdit ? el("button", { class: "btn", type: "button", onClick: editFacts }, "Edit")
            : writable && !vuln.team_id ? el("span", { class: "muted text-sm", title: "A CVE is shared by every team. To change its severity for one of your systems, override it on that finding.",
              text: "Shared CVE: only an Admin edits it" }) : null)),
      el("div", { class: "card row gap-12 items-center flex-wrap" },
        severityBadge(vuln.severity),
        vuln.cvss_score != null ? el("span", { text: `CVSS ${Number(vuln.cvss_score).toFixed(1)}` }) : null,
        vuln.epss_score != null ? el("span", { title: "Chance of exploitation in the next 30 days (FIRST EPSS)", text: `EPSS ${formatEpss(vuln.epss_score)}` }) : null,
        kevBadge(vuln),
        el("span", { class: "muted", text: "·" }),
        stats.affected_systems
          ? el("a", { href: `#${findingsLink({ vulnerability_id: String(vulnId) })}`, class: "font-semibold",
              text: stats.affected_systems === 1 ? "Open on 1 of your systems" : `Open on ${stats.affected_systems} of your systems` })
          : el("span", { text: stats.total_findings ? "Resolved on all your systems" : "Not found on your systems" }),
        el("span", { text: affectedVersions.length ? `Affects ${affectedVersions.length} app version${affectedVersions.length === 1 ? "" : "s"}` : "No app versions marked affected" })),
      el("div", { class: "grid-2-col" },
        card("About",
          el("p", { class: "text-pre-wrap mt-0", text: vuln.description || "No description." }),
          refs.length ? el("div", { class: "flex-col-2 mt-8" }, el("div", { class: "text-label", text: "References" }), ...refs.slice(0, 12)) : null),
        card("Facts", facts([
          ["CVSS", vuln.cvss_score != null ? `${Number(vuln.cvss_score).toFixed(1)}${vuln.cvss_version ? ` (v${vuln.cvss_version})` : ""}` : null],
          ["Vector", vuln.cvss_vector ? el("code", { class: "text-sm code-wrap", text: vuln.cvss_vector }) : null],
          ["CWE", vuln.cwe_id],
          ["EPSS", vuln.epss_score != null ? `${formatEpss(vuln.epss_score)}${vuln.epss_percentile != null ? `, ${Math.round(vuln.epss_percentile * 100)}th percentile` : ""}` : null],
          ["In CISA KEV since", vuln.known_exploited ? (vuln.kev_date_added || "yes") : null],
          ["Published", vuln.published_date ? formatDate(vuln.published_date) : null],
          ["Last modified", vuln.last_modified_date ? formatDate(vuln.last_modified_date) : null],
          ["Added to the catalog", formatDate(vuln.created_at)],
          ["Visible to", vuln.team_name ? `team ${vuln.team_name}` : "everyone"],
        ]))),
      card(null,
        el("div", { class: "row flex-between items-center flex-wrap gap-8" },
          el("h2", { class: "mt-0 text-lg", text: `On your systems${findings?.total ? ` (${findings.total})` : ""}` }), toggle),
        findingsTable,
        findings?.total > rows.length ? el("p", { class: "muted mt-8" }, `Showing ${rows.length} of ${findings.total}. `,
          el("a", { href: `#${findingsLink({ vulnerability_id: String(vulnId), status: showResolved ? "all" : "Open,In Progress" })}`, text: "See all in Findings" })) : null),
      el("section", { class: "card mt-12", id: "app-versions" },
        el("h2", { class: "mt-0 text-lg", text: "Your app versions" }),
        el("p", { class: "muted mt-0", text: "Versions of software you build that contain this vulnerability, with an optional owner and fix-by date." }),
        renderVersionsSection(vuln, vulnId, render, writable)),
      el("details", { class: "card mt-12" },
        el("summary", { class: "font-semibold", text: "Threat model per app version (attack vectors, impacts)" }),
        renderAttackVectorsSection(vuln, vulnId, render, writable, canEdit),
        renderTerminalImpactsSection(vuln, vulnId, render, canEdit)),
      card(`Notes${comments?.length ? ` (${comments.length})` : ""}`,
        el("p", { class: "muted mt-0", text: vuln.team_id
          ? "Visible to your team. For one system, comment on its finding."
          : "Each team sees only its own notes on a shared CVE (Admins see all). A new note goes to your current team. For one system, comment on its finding." }),
        notes),
      card("History", activity?.length
        ? el("ol", { class: "timeline" }, ...activity.slice(0, 50).map((item) => {
            const changes = changesFromAudit(item.old_values, item.new_values);
            return el("li", { class: "timeline-item" },
              el("div", {},
                el("span", { class: "font-semibold", text: actionLabel(item.action, item.table_name) }),
                el("span", { class: "muted", text: ` · ${item.user?.username || "system"} · ${formatDateTime(item.created_at)}` })),
              changes.length ? el("ul", { class: "change-list" }, ...changes.slice(0, 8).map((c) => el("li", { text: describeChange(c) }))) : null);
          }))
        : el("p", { class: "muted", text: "Nothing recorded yet." })),
    );
  }

  await render();
  return container;
}
