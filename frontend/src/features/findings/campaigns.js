import { el, setChildren } from "../../ui/dom/el.js";
import { formModal } from "../../ui/components/modal.js";
import { toast } from "../../ui/components/toast.js";
import { listCampaigns, saveCampaign } from "../../api/findings.js";
import { listActiveUsers } from "../../api/users.js";

export function campaignPanel({ writable, onFilter, onSaved }) {
  const content = el("div", {});
  const panel = el("details", { class: "card mt-8" },
    el("summary", {}, "Remediation campaigns"), content);
  let items = [];
  let sequence = 0;

  async function refresh() {
    const current = ++sequence;
    try {
      const response = await listCampaigns();
      if (sequence !== current) return;
      items = response.items;
      setChildren(content,
        !items.length ? el("p", { class: "muted", text: writable
          ? "Select findings below to start a campaign." : "No campaigns yet." }) : null,
        ...items.map((c) => el("div", { class: "row gap-12 flex-wrap items-center mt-8" },
          el("button", { class: "btn", onClick: () => onFilter(c.id), text: c.name }),
          el("span", { text: c.owner || "Unassigned" }),
          el("span", { class: c.overdue ? "text-danger" : "muted", text: `${c.overdue ? "Overdue" : "Due"} · ${c.deadline}` }),
          el("progress", { max: c.total || 1, value: c.completed, "aria-label": c.name }),
          el("span", { text: `${c.completed} of ${c.total} complete` }),
          writable ? el("button", { class: "btn btn-sm", onClick: () => edit(c) }, "Edit") : null)));
    } catch (error) {
      if (current === sequence) content.textContent = error.message;
    }
  }

  async function edit(campaign, ids = []) {
    try {
      const users = await listActiveUsers();
      const result = await formModal({
        title: campaign ? "Edit campaign" : "New campaign",
        message: campaign ? campaign.name : `Group ${ids.length} selected findings from one team. Resolved and closed findings count as complete.`,
        fields: [
          { name: "name", label: "Name", required: true, value: campaign?.name || "" },
          { name: "owner_id", label: "Owner", type: "select", required: true, value: campaign?.owner_id || "",
            options: [{ value: "", label: "Choose a team member or Admin" },
              ...(users.items || users).map((u) => ({ value: u.id, label: u.username }))] },
          { name: "deadline", label: "Deadline (UTC)", type: "date", required: true, value: campaign?.deadline || "" },
        ],
        onSubmit: (values) => saveCampaign(campaign?.id, { ...values, owner_id: Number(values.owner_id), finding_ids: ids }),
      });
      if (result) {
        panel.open = true;
        onSaved();
      }
    } catch (error) {
      toast({ title: "Campaign unavailable", message: error.message, variant: "error" });
    }
  }

  function actions(ids) {
    return [
      el("button", { class: "btn", onClick: () => edit(null, ids) }, "New campaign"),
      items.length ? el("button", { class: "btn", onClick: async () => {
        const result = await formModal({ title: "Add to campaign", fields: [
          { name: "campaign", label: "Campaign", type: "select", required: true,
            options: items.map((c) => ({ value: c.id, label: `${c.name} · Team #${c.team_id}` })) },
        ], onSubmit: (v) => saveCampaign(v.campaign, { finding_ids: ids }) });
        if (result) {
          panel.open = true;
          onSaved();
        }
      } }, "Add to campaign") : null,
    ];
  }

  return { panel, refresh, actions, label: (id) => items.find((item) => item.id === id)?.name || `#${id}` };
}
