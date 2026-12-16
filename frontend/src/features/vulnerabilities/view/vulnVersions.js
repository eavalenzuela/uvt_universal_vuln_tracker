import { el } from "../../../ui/dom/el.js";
import { toast } from "../../../ui/components/toast.js";
import { confirmModal } from "../../../ui/components/modal.js";
import {
  updateVulnerabilityVersion,
  deleteVulnerabilityVersion,
  attachVulnerabilityVersions,
} from "../../../api/vulnerabilities.js";
import { formatDate } from "../selectors/formatters.js";
import { deploymentSyncSummary } from "../../findings/findingShared.js";
import { MITIGATION_OPTIONS, ensureProductVersions, slaBadge } from "./vulnShared.js";
import { ensureActiveUsers } from "../../dashboard/view/dashboardConstants.js";

// Linking, editing or removing an app version updates the findings of every
// system running it (v4.9.0); say so when it did.
function withSystems(message, res) {
  const summary = deploymentSyncSummary(res);
  return summary ? `${message} Systems running it: ${summary}.` : message;
}

// App-level owner and SLA are optional and start blank; the date picker
// stores the end of the chosen day in UTC.
export function slaDateToIso(value) {
  return value ? `${value}T23:59:59Z` : null;
}

function ownerSelectFor(mapping) {
  const select = el("select", { class: "input", "aria-label": "Owner" },
    el("option", { value: "", text: "No owner" }));
  if (mapping.owner) {
    select.appendChild(el("option", { value: String(mapping.owner.id), text: mapping.owner.username, selected: true }));
  }
  ensureActiveUsers().then((users) => {
    users
      .filter((u) => u.role !== "Viewer" && u.id !== mapping.owner?.id)
      .forEach((u) => select.appendChild(el("option", { value: String(u.id), text: u.username })));
  });
  return select;
}

function renderVersionRow(mapping, vulnId, reloadDetails, canEdit) {
  const affectedToggle = el("input", { type: "checkbox", checked: mapping.affected });
  const fixedInput = el("input", { class: "input", value: mapping.fixed_in_version || "", placeholder: "Fixed in version" });
  const mitigationSelect = el(
    "select",
    { class: "input" },
    ...MITIGATION_OPTIONS.map((m) => el("option", { value: m, text: m, selected: m === mapping.mitigation_status })),
  );
  const notesInput = el("textarea", { class: "input", value: mapping.notes || "", placeholder: "Notes" });
  const ownerSelect = ownerSelectFor(mapping);
  const slaInput = el("input", { class: "input", type: "date", value: (mapping.sla_due_at || "").slice(0, 10), "aria-label": "SLA due date" });

  const saveBtn = el("button", { class: "btn primary", type: "button" }, "Save");
  const deleteBtn = el("button", { class: "btn text-danger", type: "button" }, "Remove");

  if (canEdit) {
    saveBtn.addEventListener("click", async () => {
      saveBtn.disabled = true;
      deleteBtn.disabled = true;
      saveBtn.textContent = "Saving...";
      try {
        const res = await updateVulnerabilityVersion(vulnId, mapping.id, {
          affected: affectedToggle.checked,
          fixed_in_version: fixedInput.value || undefined,
          mitigation_status: mitigationSelect.value || undefined,
          notes: notesInput.value || undefined,
          owner_id: ownerSelect.value ? Number(ownerSelect.value) : null,
          sla_due_at: slaDateToIso(slaInput.value),
        });
        toast({ title: "Mapping updated", message: withSystems(`${mapping.version} updated.`, res) });
        await reloadDetails();
      } catch (err) {
        toast({ title: "Failed", message: err?.message || "Unable to update mapping" });
      } finally {
        saveBtn.disabled = false;
        deleteBtn.disabled = false;
        saveBtn.textContent = "Save";
      }
    });

    deleteBtn.addEventListener("click", async () => {
      if (!(await confirmModal({ title: "Detach version", message: "Remove this product version from the vulnerability?", confirmText: "Remove", danger: true }))) return;
      saveBtn.disabled = true;
      deleteBtn.disabled = true;
      try {
        const res = await deleteVulnerabilityVersion(vulnId, mapping.id);
        toast({ title: "Version detached", message: withSystems(`${mapping.version || "Version"} removed.`, res) });
        await reloadDetails();
      } catch (err) {
        toast({ title: "Failed", message: err?.message || "Unable to remove mapping" });
      } finally {
        saveBtn.disabled = false;
        deleteBtn.disabled = false;
      }
    });
  } else {
    affectedToggle.disabled = true;
    fixedInput.disabled = true;
    mitigationSelect.disabled = true;
    notesInput.disabled = true;
    ownerSelect.disabled = true;
    slaInput.disabled = true;
  }

  return el(
    "div",
    { class: "card p-10 flex-col-8" },
    el(
      "div",
      { class: "row flex-between gap-8" },
      el(
        "div",
        {},
        el("div", { class: "muted", text: mapping.product_name || "Product" }),
        el("div", { class: "font-semibold", text: mapping.version || "Version" }),
        mapping.release_date ? el("div", { class: "muted", text: `Released ${formatDate(mapping.release_date)}` }) : null,
        mapping.sla_state ? slaBadge(mapping.sla_state) : null,
      ),
      canEdit
        ? el("div", { class: "row gap-6 items-center" }, deleteBtn, saveBtn)
        : null,
    ),
    el(
      "div",
      { class: "row gap-8 flex-wrap items-center" },
      el(
        "label",
        { class: "row gap-6 items-center" },
        affectedToggle,
        el("span", { text: "Affected" }),
      ),
      el("div", { class: "flex-1", style: "min-width: 180px;" }, el("div", { class: "muted", text: "Fixed in" }), fixedInput),
      el("div", { class: "flex-1", style: "min-width: 180px;" }, el("div", { class: "muted", text: "Mitigation" }), mitigationSelect),
    ),
    el(
      "div",
      { class: "row gap-8 flex-wrap items-center" },
      el("div", { class: "flex-1", style: "min-width: 180px;" }, el("div", { class: "muted", text: "Owner (optional)" }), ownerSelect),
      el("div", { class: "flex-1", style: "min-width: 180px;" }, el("div", { class: "muted", text: "SLA due (optional)" }), slaInput),
    ),
    el("div", {}, el("div", { class: "muted", text: "Notes" }), notesInput),
  );
}

export function renderVersionsSection(detailData, vulnId, reloadDetails, canEdit) {
  const container = el("div", {});
  const list = el("div", { class: "flex-col-8" });

  if (!detailData.affected_versions?.length) {
    list.appendChild(el("div", { class: "muted", text: "No affected product versions linked." }));
  } else {
    detailData.affected_versions.forEach((m) => list.appendChild(renderVersionRow(m, vulnId, reloadDetails, canEdit)));
  }

  container.appendChild(el("h4", { text: "Affected product versions" }));
  container.appendChild(list);

  if (canEdit) {
    const select = el("select", { class: "input", multiple: "true", size: "6" });
    const addBtn = el("button", { class: "btn primary", type: "button" }, "Attach versions");
    const refreshOptions = async () => {
      const options = await ensureProductVersions();
      const existingIds = new Set((detailData.affected_versions || []).map((m) => m.product_version_id));
      select.innerHTML = "";
      if (!options.length) {
        select.appendChild(el("option", { text: "No product versions available", disabled: "true" }));
        return;
      }
      options
        .filter((pv) => !existingIds.has(pv.id))
        .forEach((pv) => {
          select.appendChild(
            el("option", { value: pv.id, text: `${pv.product_name || "Product"} ${pv.version}` })
          );
        });
    };

    addBtn.addEventListener("click", async () => {
      const ids = Array.from(select.selectedOptions || []).map((o) => Number(o.value));
      if (!ids.length) {
        toast({ title: "Select versions", message: "Choose at least one product version to attach." });
        return;
      }
      addBtn.disabled = true;
      addBtn.textContent = "Attaching...";
      try {
        const res = await attachVulnerabilityVersions(vulnId, ids);
        toast({ title: "Attached", message: withSystems(`${ids.length} version(s) linked.`, res) });
        await reloadDetails();
        await refreshOptions();
      } catch (err) {
        toast({ title: "Failed", message: err?.message || "Unable to attach versions" });
      } finally {
        addBtn.disabled = false;
        addBtn.textContent = "Attach versions";
      }
    });

    refreshOptions();

    container.appendChild(el("div", { class: "divider", style: "margin: 10px 0;" }));
    container.appendChild(
      el(
        "div",
        { class: "flex-col-8" },
        el("div", { class: "muted", text: "Link additional product versions" }),
        select,
        el("div", { class: "row flex-end" }, addBtn),
      )
    );
  }

  return container;
}
