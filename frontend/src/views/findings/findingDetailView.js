// One finding: a vulnerability on one system. Triage (status, severity in
// this context, assignee), the risk decision and its Admin sign-off, where it
// is on the system, the vulnerability's facts, sightings, comments, history.
import { el, setChildren } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { confirmModal, formModal, promptModal } from "../../ui/components/modal.js";
import { withLoading } from "../../ui/components/loading.js";
import { navigate } from "../../router/router.js";
import { getState } from "../../state/store.js";
import { canWrite, isAdmin } from "../../state/permissions.js";
import { listActiveUsers } from "../../api/users.js";
import {
  acceptFindingRisk,
  addFindingComment,
  clearFindingSignoff,
  deleteFindingComment,
  getFinding,
  listFindingActivity,
  listFindingComments,
  revokeFindingRisk,
  signOffFindingRisk,
  updateFinding,
} from "../../api/findings.js";
import { actionLabel, changesFromAudit, describeChange } from "../../features/vulnerabilities/view/historyFormat.js";
import {
  FINDING_STATUSES,
  SEVERITIES,
  formatDate,
  formatDateTime,
  kevBadge,
  relativeTime,
  severityBadge,
  slaBadge,
  statusPill,
  systemTypeLabel,
  findingSourceLabel,
  packageLine,
  isDeploymentSource,
  ticketHref,
  ticketLabel,
} from "../../features/findings/findingShared.js";

const DEFAULT_ACCEPTANCE_DAYS = 90;
const MAX_ACCEPTANCE_DAYS = 365;

function facts(pairs) {
  return el("dl", { class: "facts" }, ...pairs.filter(([, v]) => v !== null && v !== undefined && v !== "")
    .flatMap(([label, value]) => [el("div", {}, el("dt", { text: label }),
      el("dd", {}, value instanceof Node ? value : String(value)))]));
}

function labelled(label, control) {
  return el("div", { class: "flex-col-4" }, el("span", { class: "text-label", text: label }), control);
}

function card(title, ...children) {
  return el("section", { class: "card mt-12" }, title ? el("h2", { class: "mt-0 text-lg", text: title }) : null, ...children);
}

export async function FindingDetailView(params = {}) {
  const id = Number(params.id);
  const container = el("div", {}, el("p", { class: "muted", text: "Loading finding…" }));
  if (!Number.isInteger(id) || id <= 0) {
    return el("div", { class: "card" }, el("h1", { class: "page-title", text: "Finding" }), el("p", { text: "Invalid finding id." }));
  }
  const state = getState();
  const me = state?.session?.user;
  const writable = canWrite(state);
  const admin = isAdmin(state);

  async function act(fn, success, failure) {
    try {
      await fn();
      if (success) toast({ title: success, variant: "success" });
    } catch (e) {
      toast({ title: failure, message: e?.message || "", variant: "error" });
    }
    await render();
  }

  async function render() {
    let f;
    let comments;
    let activity;
    let users;
    try {
      [f, comments, activity, users] = await Promise.all([
        getFinding(id),
        listFindingComments(id).then((r) => r?.items || []).catch(() => []),
        listFindingActivity(id).catch(() => []),
        writable ? listActiveUsers().then((r) => (Array.isArray(r) ? r : r?.items || [])).catch(() => []) : [],
      ]);
    } catch (e) {
      setChildren(container, el("div", { class: "card" },
        el("h1", { class: "page-title", text: "Finding" }),
        el("p", { text: e?.status === 404 ? "This finding does not exist, or it belongs to a team you are not in." : `Could not load the finding: ${e?.message || "error"}` }),
        el("button", { class: "btn", type: "button", onClick: () => navigate("/findings") }, "All findings")));
      return;
    }
    const v = f.vulnerability || {};
    const s = f.system || {};
    const userName = (uid) => {
      const u = users.find((x) => Number(x.id) === Number(uid));
      return u ? (u.full_name || u.username) : null;
    };

    // --- triage bar ----------------------------------------------------------
    const statusSel = el("select", { class: "input", "aria-label": "Status" },
      ...FINDING_STATUSES.map((st) => el("option", { value: st, text: st })));
    statusSel.value = f.status;
    statusSel.addEventListener("change", () => act(() => updateFinding(id, { status: statusSel.value }), `Status: ${statusSel.value}`, "Could not change status"));

    const assigneeSel = el("select", { class: "input", "aria-label": "Assignee" },
      el("option", { value: "", text: "Unassigned" }),
      ...users.filter((u) => u.role !== "Viewer").map((u) => el("option", { value: String(u.id), text: u.full_name || u.username })));
    if (f.assigned_to && !users.some((u) => Number(u.id) === Number(f.assigned_to))) {
      assigneeSel.appendChild(el("option", { value: String(f.assigned_to), text: f.assignee?.username || `User ${f.assigned_to}` }));
    }
    assigneeSel.value = f.assigned_to ? String(f.assigned_to) : "";
    assigneeSel.addEventListener("change", () => act(
      () => updateFinding(id, { assigned_to: assigneeSel.value ? Number(assigneeSel.value) : null }), "Assignee updated", "Could not assign"));

    async function overrideSeverity() {
      const values = await formModal({
        title: "Severity on this system",
        message: `The vulnerability is rated ${v.severity || "unrated"}. Override it for this system when its context changes the risk (exposure, compensating controls, data). The SLA is recalculated.`,
        confirmText: "Save",
        fields: [
          { name: "severity", label: "Severity here", type: "select", value: f.severity_override || "",
            options: [{ value: "", label: `Same as the vulnerability (${v.severity || "unrated"})` }, ...SEVERITIES.map((x) => ({ value: x, label: x }))] },
          { name: "reason", label: "Why", type: "textarea", rows: 3, value: f.severity_override_reason || "",
            help: "Required when overriding; kept in the history." },
        ],
        validate: (x) => (x.severity && x.reason.trim().length < 5 ? "Say why (at least 5 characters)." : null),
      });
      if (!values) return;
      await act(() => updateFinding(id, values.severity
        ? { severity_override: values.severity, severity_override_reason: values.reason.trim() }
        : { severity_override: null }), "Severity updated", "Could not change severity");
    }

    const triage = writable
      ? el("div", { class: "card action-bar", role: "group", "aria-label": "Triage" },
          labelled("Status", statusSel),
          labelled("Severity", el("div", { class: "row gap-8 items-center" }, severityBadge(f.severity),
            f.severity_override ? el("span", { class: "muted", text: `(was ${f.vulnerability_severity || "unrated"})` }) : null,
            el("button", { class: "btn btn-sm", type: "button", onClick: overrideSeverity }, f.severity_override ? "Change…" : "Override…"))),
          labelled("Assignee", el("div", { class: "row gap-8" }, assigneeSel,
            me && Number(f.assigned_to) !== Number(me.id)
              ? el("button", { class: "btn btn-sm", type: "button", onClick: () => act(() => updateFinding(id, { assigned_to: me.id }), "Assigned to you", "Could not assign") }, "Assign to me")
              : null)),
          labelled("SLA", el("div", { class: "row gap-8 items-center" }, slaBadge(f.sla_state),
            el("span", { class: "muted", text: f.sla_due_at ? `due ${formatDate(f.sla_due_at)}` : "no due date" }))),
        )
      : el("div", { class: "card row gap-12 items-center flex-wrap" }, statusPill(f.status), severityBadge(f.severity), slaBadge(f.sla_state),
          el("span", { class: "muted", text: f.assignee ? `Assigned to ${f.assignee.username}` : "Unassigned" }));

    // --- risk decision --------------------------------------------------------
    async function acceptRisk() {
      const plus = (days) => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);
      const values = await formModal({
        title: "Accept risk",
        message: f.requires_approval_on_request ? "The SLA continues until a different Admin approves your request." : "Acceptance pauses the SLA until the review date. Admin review is optional.",
        confirmText: f.requires_approval_on_request ? "Request approval" : "Accept risk",
        fields: [
          { name: "reason", label: "Reason", type: "textarea", rows: 4, required: true,
            help: "At least 10 characters: compensating controls, business justification, ticket." },
          { name: "until", label: "Review by", type: "date", required: true, value: plus(DEFAULT_ACCEPTANCE_DAYS),
            min: plus(1), max: plus(MAX_ACCEPTANCE_DAYS), help: `At most ${MAX_ACCEPTANCE_DAYS} days from today.` },
        ],
        validate: (x) => (x.reason.trim().length < 10 ? "Give a reason of at least 10 characters." : null),
      });
      if (!values) return;
      await act(() => acceptFindingRisk(id, { reason: values.reason.trim(), until: new Date(`${values.until}T23:59:59`).toISOString() }),
        f.requires_approval_on_request ? "Approval requested" : "Risk accepted", "Could not accept risk");
    }
    async function revokeRisk() {
      if (!(await confirmModal({ title: "Revoke risk acceptance", message: "Return this finding to the active queue? Its SLA applies again and any sign-off is cleared.", confirmText: "Revoke", danger: true }))) return;
      await act(() => revokeFindingRisk(id), "Risk acceptance revoked", "Could not revoke");
    }
    async function signOff() {
      const note = await promptModal({ title: "Sign off risk acceptance", message: f.risk_approval_required ? "Approve this request and pause the SLA until expiry?" : "Record your review of this decision.", inputLabel: "Note (optional)", confirmText: "Sign off" });
      if (note === null || note === undefined) return;
      await act(() => signOffFindingRisk(id, note || ""), "Signed off", "Could not sign off");
    }
    async function withdrawSignoff() {
      if (!(await confirmModal({ title: "Withdraw sign-off", message: f.risk_approval_required ? "Withdraw approval and resume the SLA?" : "Remove the review? The acceptance stays in effect.", confirmText: "Withdraw", danger: true }))) return;
      await act(() => clearFindingSignoff(id), "Sign-off withdrawn", "Could not withdraw sign-off");
    }

    const risk = f.risk_accepted || f.risk_approval_pending
      ? el("section", { class: "card mt-12 risk-banner" },
          el("div", { class: "row flex-between items-center flex-wrap gap-8" },
            el("div", {},
              el("div", { class: "font-semibold", text: f.risk_approval_pending ? `Approval requested until ${formatDate(f.risk_accepted_until)}` : `Risk accepted until ${formatDate(f.risk_accepted_until)}` }),
              el("div", { class: "muted", text: `By ${f.risk_accepted_by?.username || "unknown"} on ${formatDate(f.risk_accepted_at)}` })),
            el("div", { class: "row gap-8" },
              admin && !f.risk_signed_off && (!f.risk_approval_required || f.risk_accepted_by?.id !== me?.id) ? el("button", { class: "btn", type: "button", onClick: signOff }, "Sign off…") : null,
              admin && f.risk_signed_off ? el("button", { class: "btn", type: "button", onClick: withdrawSignoff }, "Withdraw sign-off") : null,
              writable ? el("button", { class: "btn", type: "button", onClick: revokeRisk }, "Revoke") : null)),
          f.risk_acceptance_reason ? el("div", { class: "text-pre-wrap mt-8", text: f.risk_acceptance_reason }) : null,
          el("div", { class: "mt-8" }, f.risk_signed_off
            ? el("span", { class: "badge badge-low", title: f.risk_signoff_note || "" },
                `Signed off by ${f.risk_signoff_by?.username || "an Admin"} on ${formatDate(f.risk_signoff_at)}${f.risk_signoff_note ? `: ${f.risk_signoff_note}` : ""}`)
            : el("span", { class: "badge badge-none" }, f.risk_approval_required ? "Pending independent Admin approval · SLA running" : "Awaiting optional Admin sign-off")))
      : (writable && ["Open", "In Progress"].includes(f.status)
          ? el("div", { class: "row mt-8" }, el("button", { class: "btn", type: "button", onClick: acceptRisk }, "Accept risk…"))
          : null);

    // --- where, and the vulnerability ----------------------------------------
    const where = card("On this system", facts([
      ["System", el("a", { href: `#/systems/${f.system_id}`, text: s.name || `#${f.system_id}` })],
      ["Type", [systemTypeLabel(s.system_type), s.environment, s.criticality ? `${s.criticality} criticality` : null].filter(Boolean).join(" · ")],
      ["Package", f.package_name],
      ["Installed", f.installed_version],
      ["Fixed in", f.fixed_version || (f.package_name ? "No fix listed" : null)],
      ["Location", f.location],
      ["Source", findingSourceLabel(f.source)],
      ["First seen", formatDateTime(f.first_seen_at)],
      ["Last seen", `${formatDateTime(f.last_seen_at)} (${relativeTime(f.last_seen_at)})`],
      ["Resolved", f.resolved_at ? formatDateTime(f.resolved_at) : null],
      ["Recorded by", f.created_by?.username],
      ["Issues", (f.tickets || []).length ? el("span", {}, ...f.tickets.flatMap((t, i) => {
        const href = ticketHref(t);
        const label = ticketLabel(t) + (t.last_error ? " ⚠" : "");
        const attrs = { text: label, title: t.last_error ? `Last sync failed: ${t.last_error}` : "", "data-testid": "finding-ticket" };
        return [i ? ", " : null, href ? el("a", { ...attrs, href, target: "_blank", rel: "noopener noreferrer" }) : el("span", attrs)];
      })) : null],
    ]),
    f.severity_override ? el("p", { class: "muted mt-8", text: `Severity overridden to ${f.severity_override} by ${f.severity_override_by?.username || "unknown"}: ${f.severity_override_reason || ""}` }) : null);

    const refs = (v.references || []).filter((r) => typeof r === "string" && /^https?:\/\//.test(r)).slice(0, 8);
    const vulnCard = card("Vulnerability",
      el("div", { class: "row gap-8 items-center flex-wrap" },
        el("a", { href: `#/vulnerabilities/${f.vulnerability_id}`, class: "font-semibold", text: v.cve_id || v.title || `#${f.vulnerability_id}` }),
        severityBadge(v.severity), kevBadge(v)),
      v.cve_id ? el("p", { class: "mt-8", text: v.title || "" }) : null,
      facts([
        ["CVSS", v.cvss_score != null ? `${v.cvss_score}${v.cvss_vector ? ` (${v.cvss_vector})` : ""}` : null],
        ["EPSS", v.epss_score != null ? `${(v.epss_score * 100).toFixed(1)}% chance of exploitation in 30 days${v.epss_percentile != null ? `, ${Math.round(v.epss_percentile * 100)}th percentile` : ""}` : null],
        ["CWE", v.cwe_id],
        ["Published", v.published_date],
      ]),
      v.description ? el("details", { class: "mt-8" }, el("summary", {}, "Description"), el("p", { class: "text-pre-wrap", text: v.description })) : null,
      refs.length ? el("details", { class: "mt-8" }, el("summary", {}, `References (${refs.length})`),
        el("ul", {}, ...refs.map((r) => el("li", {}, el("a", { href: r, target: "_blank", rel: "noopener noreferrer", text: r }))))) : null,
      el("div", { class: "mt-8" }, el("a", { href: `#/findings?vulnerability_id=${f.vulnerability_id}&status=all`, text: "This vulnerability on other systems →" })));

    async function editDetails() {
      const values = await formModal({ title: "Details", confirmText: "Save",
        fields: [{ name: "details", label: "Details", type: "textarea", rows: 8, value: f.details || "",
          help: "Scanner output, how it was confirmed, where exactly it is." }] });
      if (!values) return;
      await act(() => updateFinding(id, { details: values.details }), "Details saved", "Could not save details");
    }
    const detailsCard = (f.details || writable)
      ? card("Details",
          f.details ? el("div", { class: "text-pre-wrap", text: f.details }) : el("p", { class: "muted", text: "None recorded." }),
          writable ? el("button", { class: "btn btn-sm mt-8", type: "button", onClick: editDetails }, f.details ? "Edit" : "Add details") : null)
      : null;

    const evidence = f.active_evidence || [];
    const evidenceCard = evidence.length ? card(`Active evidence (${evidence.length})`,
      el("ul", { class: "timeline" }, ...evidence.map((e) => el("li", { class: "timeline-item" },
        el("strong", { text: findingSourceLabel(e.source) }),
        el("div", { text: [e.package_name && packageLine(e), e.location, e.source_ref].filter(Boolean).join(" · ") }),
        el("span", { class: "muted", text: `Last seen ${formatDateTime(e.last_seen_at)}` }),
      )))) : null;
    const sightings = card(`Sightings (${f.observation_count ?? (f.observations || []).length})`,
      (f.observations || []).length
        ? el("ul", { class: "timeline" }, ...(f.observations || []).map((o) => el("li", { class: "timeline-item" },
            el("span", { class: "font-semibold", text: findingSourceLabel(o.source) }),
            el("span", { class: "muted", text: ` · ${formatDateTime(o.observed_at)}${o.source_ref && !isDeploymentSource(o.source) ? ` · ${o.source_ref}` : ""}` }))))
        : el("p", { class: "muted", text: "Recorded by hand; no scanner has reported it." }));

    // --- comments and history ----------------------------------------------------
    const commentInput = el("textarea", { class: "input", rows: 3, "aria-label": "New comment", placeholder: "Add a comment" });
    const commentsCard = card(`Comments (${comments.length})`,
      comments.length
        ? el("ul", { class: "timeline" }, ...comments.map((c) => el("li", { class: "timeline-item" },
            el("div", { class: "row gap-8 items-center" },
              el("span", { class: "font-semibold", text: c.author_username || "unknown" }),
              el("span", { class: "muted", text: formatDateTime(c.created_at) }),
              (admin || Number(c.author_id) === Number(me?.id)) && writable
                ? el("button", { class: "btn btn-sm", type: "button", "aria-label": "Delete comment", onClick: async () => {
                    if (await confirmModal({ title: "Delete comment", message: "Delete this comment?", confirmText: "Delete", danger: true })) {
                      await act(() => deleteFindingComment(id, c.id), "Comment deleted", "Could not delete comment");
                    }
                  } }, "Delete")
                : null),
            el("div", { class: "text-pre-wrap", text: c.body }))))
        : el("p", { class: "muted", text: "No comments yet." }),
      writable ? el("div", { class: "flex-col-8 mt-8" }, commentInput,
        el("div", {}, el("button", { class: "btn", type: "button", onClick: withLoading(async () => {
          const body = commentInput.value.trim();
          if (!body) return;
          await act(() => addFindingComment(id, body), null, "Could not add comment");
        }, { loadingText: "Posting…" }) }, "Add comment"))) : null);

    const history = card("History", activity.length
      ? el("ul", { class: "timeline" }, ...activity.map((a) => {
          const changes = changesFromAudit(a.old_values, a.new_values, userName);
          return el("li", { class: "timeline-item" },
            el("div", {}, el("span", { class: "font-semibold", text: actionLabel(a.action, a.table_name) }),
              el("span", { class: "muted", text: ` · ${a.user?.username || "system"} · ${formatDateTime(a.created_at)}` })),
            changes.length ? el("ul", { class: "change-list" }, ...changes.slice(0, 8).map((c) => el("li", { text: describeChange(c) }))) : null);
        }))
      : el("p", { class: "muted", text: "No recorded changes." }));

    setChildren(container, 
      el("div", { class: "row flex-between items-center mb-8 flex-wrap gap-8" },
        el("div", {},
          el("p", { class: "muted mt-0 mb-0" }, el("a", { href: "#/findings", text: "Findings" }), " / ",
            el("a", { href: `#/systems/${f.system_id}`, text: s.name || "system" })),
          el("h1", { class: "page-title", text: `${v.cve_id || v.title || "Finding"} on ${s.name || "system"}` }),
          v.cve_id && v.title ? el("p", { class: "muted mt-0", text: v.title }) : null),
        el("div", { class: "row gap-8" }, statusPill(f.status), f.risk_accepted ? el("span", { class: "badge badge-sla-accepted" }, "Risk accepted") : null)),
      triage,
      risk,
      el("div", { class: "grid-2-col" }, where, vulnCard),
      evidenceCard,
      detailsCard,
      sightings,
      commentsCard,
      history,
    );
  }

  await render();
  return container;
}
