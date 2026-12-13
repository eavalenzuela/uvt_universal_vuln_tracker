import { el } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { confirmModal, formModal, promptModal } from "../../ui/components/modal.js";
import {
  kevBadge,
  slaBadge,
  STATUS_OPTIONS,
  SEVERITY_OPTIONS,
} from "../../features/vulnerabilities/view/vulnShared.js";
import { actionLabel, changesFromAudit, describeChange } from "../../features/vulnerabilities/view/historyFormat.js";
import { listActiveUsers } from "../../api/users.js";
import { withLoading } from "../../ui/components/loading.js";
import { navigate } from "../../router/router.js";
import { getState } from "../../state/store.js";
import {
  getVulnerability,
  listVulnerabilityActivity,
  listVulnerabilityComments,
  createVulnerabilityComment,
  updateVulnerabilityComment,
  deleteVulnerabilityComment,
  listVulnerabilityWatchers,
  watchVulnerability,
  unwatchVulnerability,
  listMergeCandidates,
  mergeVulnerability,
  updateVulnerability,
  acceptVulnerabilityRisk,
  revokeVulnerabilityRiskAcceptance,
} from "../../api/vulnerabilities.js";

// Merge suggestions are a side task; show only the strongest few, folded away.
const MAX_MERGE_CANDIDATES = 5;
const DEFAULT_ACCEPTANCE_DAYS = 90;
const MAX_ACCEPTANCE_DAYS = 365; // enforced server-side too

function formatDate(value) {
  if (!value) return "-";
  // Plain dates stay as they are; timestamps show the user's local date
  // (slicing the UTC string showed "until the 14th" for a choice of the 13th).
  if (!String(value).includes("T")) return String(value).slice(0, 10);
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value).slice(0, 10) : localDate(d);
}

function localDate(d) {
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function formatDateTime(value) {
  if (!value) return "-";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "-" : date.toLocaleString();
}

function field(label, value) {
  // Accept either a rendered node (e.g. a badge) or a scalar to display as text.
  const valueEl = value instanceof Node ? value : el("div", { text: value ?? "-" });
  return el("div", {}, el("div", { class: "muted", text: label }), valueEl);
}

function renderList(title, items, renderItem) {
  return el(
    "div",
    { class: "card mt-12" },
    el("h3", { class: "mt-0", text: title }),
    !items?.length
      ? el("div", { class: "muted", text: "None" })
      : el("div", { class: "flex-col-8" }, ...items.map(renderItem)),
  );
}

function renderChanges(changes) {
  if (!changes.length) return null;
  return el("ul", { class: "change-list" }, ...changes.slice(0, 8).map((c) => el("li", { text: describeChange(c) })));
}

function renderActivityItem(item, userName) {
  const actor = item?.user?.username || "system";
  return el(
    "li",
    { class: "timeline-item" },
    el("div", {},
      el("span", { class: "font-semibold", text: actionLabel(item.action, item.table_name) }),
      el("span", { class: "muted", text: ` · ${actor} · ${formatDateTime(item.created_at)}` }),
    ),
    renderChanges(changesFromAudit(item.old_values, item.new_values, userName)),
  );
}

function renderTimeline(title, items, renderItem) {
  return el(
    "div",
    { class: "card mt-12" },
    el("h3", { class: "mt-0", text: title }),
    !items?.length
      ? el("div", { class: "muted", text: "Nothing recorded yet." })
      : el("ol", { class: "timeline" }, ...items.map(renderItem)),
  );
}

function labelled(text, control) {
  return el("label", { class: "flex-col-4 action-field" }, el("span", { class: "muted", text }), control);
}

function renderMergeCandidateRow(item, onMerge) {
  const candidate = item?.candidate || {};
  return el(
    "div",
    { class: "detail-border p-10" },
    el("div", { class: "font-semibold", text: `${candidate.title || `Vulnerability ${candidate.id}`} (${candidate.severity || "-"})` }),
    el("div", { class: "muted", text: `ID ${candidate.id}${candidate.cve_id ? ` • ${candidate.cve_id}` : ""}` }),
    el("div", { class: "muted", text: `Score: ${item.score} • Reasons: ${(item.reasons || []).join(", ") || "-"}` }),
    el("button", {
      class: "btn danger",
      text: "Merge into this vulnerability",
      onClick: () => onMerge(candidate),
    }),
  );
}

function canModerateComment(currentUser, comment) {
  if (!currentUser) return false;
  return currentUser.role === "Admin" || currentUser.id === comment.author_id;
}

function renderCommentItem(item, currentUser, onRefresh) {
  const actions = [];
  if (canModerateComment(currentUser, item)) {
    actions.push(
      el("button", {
        class: "btn",
        text: "Edit",
        onClick: withLoading(async () => {
          const nextBody = await promptModal({ title: "Update comment", defaultValue: item.body || "", inputLabel: "Comment body" });
          if (nextBody === null) return;
          await updateVulnerabilityComment(item.vulnerability_id, item.id, nextBody);
          await onRefresh();
        }, { loadingText: "Saving\u2026" }),
      }),
      el("button", {
        class: "btn danger",
        text: "Delete",
        onClick: withLoading(async () => {
          const ok = await confirmModal({
            title: "Delete comment",
            message: "Delete this comment? This cannot be undone.",
            confirmText: "Delete",
            danger: true,
          });
          if (!ok) return;
          await deleteVulnerabilityComment(item.vulnerability_id, item.id);
          await onRefresh();
        }, { loadingText: "Deleting\u2026" }),
      }),
    );
  }

  return el(
    "div",
    { class: "detail-border p-10" },
    el("div", { class: "font-semibold", text: item.author?.username || `User ${item.author_id}` }),
    el("div", { class: "muted", text: `${formatDateTime(item.created_at)}${item.updated_at !== item.created_at ? " (edited)" : ""}` }),
    el("div", { class: "text-pre-wrap mt-8", text: item.body || "" }),
    actions.length ? el("div", { class: "row gap-8 mt-8" }, ...actions) : null,
  );
}

export async function VulnDetailView(params = {}) {
  const vulnId = Number(params?.id);
  if (!Number.isFinite(vulnId) || vulnId <= 0) {
    return el("div", { class: "card" }, el("h1", { class: "page-title", text: "Vulnerability detail" }), el("p", { text: "Invalid vulnerability id." }));
  }

  const currentUser = getState()?.session?.user;
  const canComment = ["Admin", "Analyst"].includes(currentUser?.role);
  const container = el("div", { class: "card" }, el("h1", { class: "page-title", text: "Vulnerability detail" }), el("p", { class: "muted", text: "Loading vulnerability..." }));

  async function render() {
    try {
      // One timeline: /activity is a superset of /history (it adds version
      // mapping changes), and showing both listed every event twice.
      const [vuln, activity, comments, watchers, mergeCandidatesPayload, usersPayload] = await Promise.all([
        getVulnerability(vulnId),
        listVulnerabilityActivity(vulnId).catch(() => []),
        listVulnerabilityComments(vulnId).catch(() => []),
        listVulnerabilityWatchers(vulnId).catch(() => []),
        listMergeCandidates(vulnId).catch(() => ({ items: [] })),
        canComment ? listActiveUsers().catch(() => []) : Promise.resolve([]),
      ]);
      const mergeCandidates = (mergeCandidatesPayload?.items || []).slice(0, MAX_MERGE_CANDIDATES);
      const users = Array.isArray(usersPayload) ? usersPayload : (usersPayload?.items ?? []);
      const userById = new Map(users.map((u) => [Number(u.id), u.full_name || u.username || u.email || `User ${u.id}`]));
      const userName = (id) => userById.get(Number(id)) || null;
      const canEdit = canComment && !vuln.is_merged;

      async function saveField(field, value, label) {
        try {
          await updateVulnerability(vulnId, { [field]: value });
          toast({ title: `${label} updated`, variant: "success" });
        } catch (err) {
          toast({ title: `Could not update ${label.toLowerCase()}`, message: err?.message || "", variant: "error" });
        }
        await render();
      }

      function enumSelect(field, label, options, current) {
        const select = el("select", { class: "input", "aria-label": label },
          ...options.map((o) => el("option", { value: o, text: o, selected: o === current ? "selected" : undefined })));
        select.value = current || "";
        select.addEventListener("change", () => saveField(field, select.value, label));
        return select;
      }

      function assigneeControls() {
        const select = el("select", { class: "input", "aria-label": "Assignee" },
          el("option", { value: "", text: "Unassigned" }),
          ...users.map((u) => el("option", { value: String(u.id), text: userName(u.id) })));
        // Keep a current assignee visible even if they are no longer active.
        if (vuln.assigned_to != null && !userById.has(Number(vuln.assigned_to))) {
          select.appendChild(el("option", { value: String(vuln.assigned_to), text: vuln.assignee_username || `User ${vuln.assigned_to}` }));
        }
        select.value = vuln.assigned_to != null ? String(vuln.assigned_to) : "";
        select.addEventListener("change", () => saveField("assigned_to", select.value ? Number(select.value) : null, "Assignee"));
        const mine = vuln.assigned_to === currentUser?.id
          ? null
          : el("button", { class: "btn", type: "button", onClick: () => saveField("assigned_to", currentUser.id, "Assignee") }, "Assign to me");
        return el("div", { class: "row gap-8" }, select, mine);
      }

      async function acceptRisk() {
        const today = new Date();
        const toDate = (d) => d.toISOString().slice(0, 10);
        const plus = (days) => toDate(new Date(today.getTime() + days * 86400000));
        const values = await formModal({
          title: "Accept risk",
          message: "Record why this finding will not be fixed for now. The acceptance expires, so the decision comes back for review.",
          confirmText: "Accept risk",
          fields: [
            { name: "reason", label: "Reason", type: "textarea", rows: 4, required: true, minLength: 10,
              help: "At least 10 characters: compensating controls, business justification, ticket." },
            { name: "until", label: "Review by", type: "date", required: true,
              value: plus(DEFAULT_ACCEPTANCE_DAYS), min: plus(1), max: plus(MAX_ACCEPTANCE_DAYS),
              help: `At most ${MAX_ACCEPTANCE_DAYS} days from today.` },
          ],
          validate: (v) => (v.reason.trim().length < 10 ? "Give a reason of at least 10 characters." : null),
        });
        if (!values) return;
        try {
          // End of the chosen day, in the user's timezone.
          const until = new Date(`${values.until}T23:59:59`).toISOString();
          await acceptVulnerabilityRisk(vulnId, { reason: values.reason.trim(), until });
          toast({ title: "Risk accepted", message: `Review by ${values.until}`, variant: "success" });
        } catch (err) {
          toast({ title: "Could not accept risk", message: err?.message || "", variant: "error" });
        }
        await render();
      }

      async function revokeRisk() {
        const ok = await confirmModal({
          title: "Revoke risk acceptance",
          message: "Return this finding to the active queue? Its SLA applies again.",
          confirmText: "Revoke",
          danger: true,
        });
        if (!ok) return;
        try {
          await revokeVulnerabilityRiskAcceptance(vulnId);
          toast({ title: "Risk acceptance revoked", variant: "success" });
        } catch (err) {
          toast({ title: "Could not revoke acceptance", message: err?.message || "", variant: "error" });
        }
        await render();
      }

      const riskBanner = vuln.risk_accepted
        ? el("div", { class: `card mt-12 risk-banner${vuln.risk_acceptance_expired ? " risk-banner-expired" : ""}` },
            el("div", { class: "font-semibold", text: vuln.risk_acceptance_expired
              ? `Risk acceptance expired on ${formatDate(vuln.risk_accepted_until)} — review needed`
              : `Risk accepted until ${formatDate(vuln.risk_accepted_until)}` }),
            el("div", { class: "muted", text: `By ${vuln.risk_accepter_username || "unknown"} on ${formatDate(vuln.risk_accepted_at)}` }),
            vuln.risk_acceptance_reason ? el("div", { class: "text-pre-wrap mt-8", text: vuln.risk_acceptance_reason }) : null,
          )
        : null;

      const actionBar = canEdit
        ? el("div", { class: "card action-bar", role: "group", "aria-label": "Triage actions" },
            labelled("Status", enumSelect("status", "Status", STATUS_OPTIONS, vuln.status)),
            labelled("Severity", enumSelect("severity", "Severity", SEVERITY_OPTIONS, vuln.severity)),
            labelled("Assignee", assigneeControls()),
            labelled("SLA", el("div", { class: "row gap-8" }, slaBadge(vuln.sla_state),
              el("span", { class: "muted", text: vuln.sla_due_at ? `due ${formatDate(vuln.sla_due_at)}` : "no due date" }))),
            el("div", { class: "action-bar-end" },
              vuln.risk_accepted
                ? el("button", { class: "btn", type: "button", onClick: revokeRisk }, "Revoke risk acceptance")
                : el("button", { class: "btn", type: "button", onClick: acceptRisk }, "Accept risk\u2026"),
              el("button", { class: "btn", type: "button", onClick: () => navigate(`/vulnerabilities?search=${encodeURIComponent(vuln.cve_id || vuln.title || "")}`) }, "Find similar"),
            ),
          )
        : null;

      const isWatching = watchers.some((watcher) => watcher.user_id === currentUser?.id);

      const commentInput = el("textarea", { class: "input", rows: 4, placeholder: "Add a comment. Mention users with @username" });
      const commentSubmit = el("button", {
        class: "btn",
        text: "Add comment",
        onClick: withLoading(async () => {
          const value = (commentInput.value || "").trim();
          if (!value) return;
          await createVulnerabilityComment(vulnId, value);
          commentInput.value = "";
          await render();
        }, { loadingText: "Posting\u2026" }),
      });

      container.innerHTML = "";
      const sections = [
        el(
          "div",
          { class: "row flex-between items-center mb-8" },
          el("h1", { class: "page-title", text: vuln.title || `Vulnerability ${vuln.id}` }),
          el("button", { class: "btn", onClick: () => navigate("/vulnerabilities") }, "Back to list"),
        ),
        vuln.cve_id ? el("p", { class: "muted", text: vuln.cve_id }) : null,
        vuln.is_merged ? el("p", { class: "muted", text: `Merged into vulnerability #${vuln.merged_into_id || "-"}` }) : null,
        actionBar,
        riskBanner,
        el("p", { text: vuln.description || "No description provided." }),
        el(
          "div",
          { class: "card p-10" },
          el("h3", { class: "mt-0", text: "Core fields" }),
          el(
            "div",
            { class: "row gap-12 flex-wrap" },
            // Shown in the triage bar instead when the user can edit.
            canEdit ? null : field("Severity", vuln.severity),
            canEdit ? null : field("Status", vuln.status),
            vuln.known_exploited ? field("Exploited", kevBadge(vuln)) : null,
            canEdit ? null : field("SLA state", slaBadge(vuln.sla_state)),
            canEdit ? null : field("SLA due", formatDateTime(vuln.sla_due_at)),
            vuln.epss_score != null ? field("EPSS", `${(vuln.epss_score * 100).toFixed(1)}%`) : null,
            field("CVSS", vuln.cvss_score ?? "-"),
            field("Attack complexity", vuln.attack_complexity),
            field("Confidentiality impact", vuln.confidentiality_impact),
            field("Integrity impact", vuln.integrity_impact),
            field("Availability impact", vuln.availability_impact),
            field("Published", formatDate(vuln.published_date)),
            field("Last modified", formatDate(vuln.last_modified_date)),
            canEdit ? null : field("Assigned to", vuln.assignee_username || (vuln.assigned_to != null ? `User ${vuln.assigned_to}` : "Unassigned")),
            field("Created by", vuln.creator_username || (vuln.created_by != null ? `User ${vuln.created_by}` : "-")),
            field(
              "Team",
              vuln.team_name || (vuln.team_id == null ? "Shared (global)" : `Team ${vuln.team_id}`),
            ),
          ),
        ),
        el(
          "div",
          { class: "card mt-12" },
          el("h3", { class: "mt-0", text: "Watchers" }),
          el("div", { class: "muted", text: watchers.length ? watchers.map((w) => w.username || `User ${w.user_id}`).join(", ") : "No watchers" }),
          canComment
            ? el("button", {
                class: "btn",
                text: isWatching ? "Unwatch" : "Watch",
                onClick: withLoading(async () => {
                  if (isWatching) await unwatchVulnerability(vulnId, currentUser.id);
                  else await watchVulnerability(vulnId);
                  await render();
                }),
              })
            : null,
        ),
        canEdit && mergeCandidates.length
          ? el(
              "details",
              { class: "card mt-12" },
              el("summary", { class: "font-semibold", text: `Possible duplicates (${mergeCandidates.length})` }),
              el(
                    "div",
                    { class: "flex-col-8 mt-8" },
                    ...mergeCandidates.map((candidate) =>
                      renderMergeCandidateRow(candidate, async (choice) => {
                        const ok = await confirmModal({
                          title: "Merge vulnerabilities",
                          message: `Merge vulnerability #${choice.id} into #${vuln.id}? This will move versions, components, comments, and watchers.`,
                          confirmText: "Merge",
                        });
                        if (!ok) return;
                        const reason = (await promptModal({ title: "Merge reason", message: "Optionally provide a reason for this merge.", inputLabel: "Reason", placeholder: "Reason (optional)" })) || undefined;
                        await mergeVulnerability(vuln.id, choice.id, reason);
                        toast({ title: "Vulnerabilities merged", message: `Merged #${choice.id} into #${vuln.id}` });
                        await render();
                      }),
                    ),
                  ),
            )
          : null,

        el(
          "div",
          { class: "card mt-12" },
          el("h3", { class: "mt-0", text: "Discussion" }),
          canComment ? el("div", { class: "flex-col-8" }, commentInput, commentSubmit) : el("div", { class: "muted", text: "You do not have permission to add comments." }),
        ),
        renderList("Comment history", comments, (item) => renderCommentItem(item, currentUser, render)),
        renderList("Linked product versions", vuln.affected_versions, (item) =>
          el("div", { class: "detail-border p-10" },
            el("div", { class: "font-semibold", text: `${item.product_name || "Product"} ${item.version || ""}` }),
            el("div", { class: "muted", text: `Affected: ${item.affected ? "Yes" : "No"} • Mitigation: ${item.mitigation_status || "-"}` }),
            item.fixed_in_version ? el("div", { text: `Fixed in: ${item.fixed_in_version}` }) : null,
            item.owner || item.sla_due_at
              ? el("div", { class: "muted", text: [
                  item.owner ? `Owner: ${item.owner.username}` : null,
                  item.sla_due_at ? `SLA due: ${formatDate(item.sla_due_at)}` : null,
                ].filter(Boolean).join(" • ") })
              : null,
            item.notes ? el("div", { class: "muted", text: item.notes }) : null,
          )
        ),
        renderTimeline("Activity", activity, (item) => renderActivityItem(item, userName)),
      ];
      // Native append() coerces null/false into stray "null"/"false" text nodes,
      // so drop falsy entries from the conditional sections before appending.
      container.append(...sections.filter(Boolean));
    } catch (err) {
      toast({ title: "Failed to load vulnerability", message: err?.message || "Unable to fetch vulnerability detail" });
      container.innerHTML = "";
      container.append(
        el("h1", { class: "page-title", text: "Vulnerability detail" }),
        el("p", { class: "muted", text: "Unable to load this vulnerability." }),
        el("button", { class: "btn", onClick: () => navigate("/vulnerabilities") }, "Back to list"),
      );
    }
  }

  await render();
  return container;
}
