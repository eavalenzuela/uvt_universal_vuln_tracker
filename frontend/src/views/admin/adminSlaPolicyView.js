import { el } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { getSlaPolicy, updateSlaPolicy } from "../../api/slaPolicy.js";
import { listProducts } from "../../api/products.js";

const SEVERITIES = ["Critical", "High", "Medium", "Low", "None"];

function dayInput(value, label) {
  return el("input", {
    class: "input max-w-120", type: "number", min: "1", max: "3650", step: "1", required: "true",
    value: String(value ?? ""), "aria-label": label,
  });
}

/**
 * Admin page for the SLA policy (days to fix per severity, per-product
 * overrides, the "due soon" window). The API existed with no screen.
 */
export async function AdminSlaPolicyView() {
  let policy;
  let products = [];
  try {
    [policy, products] = await Promise.all([
      getSlaPolicy(),
      listProducts({ page: 1, per_page: 100 }).then((r) => r?.items || []).catch(() => []),
    ]);
  } catch (e) {
    toast({ title: "Failed to load SLA policy", message: e?.message || "Request failed", variant: "error" });
    policy = { global: {}, overrides: [], due_soon_days: 7 };
  }

  const globalInputs = Object.fromEntries(SEVERITIES.map((s) => [s, dayInput(policy.global?.[s], `${s} days`)]));
  const dueSoonInput = el("input", {
    class: "input max-w-120", type: "number", min: "0", max: "365", step: "1", required: "true",
    value: String(policy.due_soon_days ?? 7), "aria-label": "Due soon window (days)",
  });

  const overrideRows = el("tbody", {});
  function addOverrideRow(o = {}) {
    const productSelect = el("select", { class: "input", "aria-label": "Product", required: "true" },
      el("option", { value: "" }, "Choose a product…"),
      ...products.map((p) => el("option", { value: String(p.id), selected: p.id === o.product_id || undefined }, p.name)),
    );
    if (o.product_id && !products.some((p) => p.id === o.product_id)) {
      productSelect.appendChild(el("option", { value: String(o.product_id), selected: "true" }, `Product #${o.product_id}`));
    }
    const severitySelect = el("select", { class: "input", "aria-label": "Severity" },
      ...SEVERITIES.map((s) => el("option", { value: s, selected: s === (o.severity || "Critical") || undefined }, s)));
    const days = dayInput(o.days ?? "", "Override days");
    const row = el("tr", {},
      el("td", {}, productSelect),
      el("td", {}, severitySelect),
      el("td", {}, days),
      el("td", {}, el("button", { class: "btn btn-sm", type: "button", onclick: () => row.remove() }, "Remove")),
    );
    row._read = () => ({ product_id: Number(productSelect.value), severity: severitySelect.value, days: Number(days.value) });
    overrideRows.appendChild(row);
  }
  (policy.overrides || []).forEach(addOverrideRow);

  const recomputeBox = el("input", { type: "checkbox", id: "sla-recompute", checked: "true" });
  const saveBtn = el("button", { class: "btn primary", type: "submit" }, "Save policy");

  const form = el("form", { class: "flex-col-12" },
    el("section", { class: "card" },
      el("h2", { text: "Days to fix, by severity" }),
      el("p", { class: "muted", text: "A finding's due date is the day it was recorded plus this many days." }),
      el("div", { class: "row gap-12 flex-wrap mt-8" },
        ...SEVERITIES.map((s) => el("label", { class: "flex-col-4" }, el("span", { class: "muted", text: s }), globalInputs[s])),
      ),
      el("label", { class: "flex-col-4 mt-12" },
        el("span", { class: "muted", text: "“Due soon” window (days before the due date)" }),
        dueSoonInput,
      ),
    ),
    el("section", { class: "card" },
      el("div", { class: "row flex-between items-center gap-8 flex-wrap" },
        el("h2", { text: "Product overrides" }),
        el("button", { class: "btn", type: "button", onclick: () => addOverrideRow() }, "Add override"),
      ),
      el("p", { class: "muted", text: "Stricter deadlines for specific products. When several apply, the shortest wins." }),
      el("div", { class: "data-table-wrap mt-8" },
        el("table", { class: "data-table compact" },
          el("thead", {}, el("tr", {},
            el("th", { scope: "col" }, "Product"), el("th", { scope: "col" }, "Severity"),
            el("th", { scope: "col" }, "Days"), el("th", { scope: "col" }, ""))),
          overrideRows,
        ),
      ),
    ),
    el("section", { class: "card" },
      el("label", { class: "row gap-8 items-center", for: "sla-recompute" },
        recomputeBox,
        el("span", { text: "Also recalculate due dates for open and in-progress findings" }),
      ),
      el("p", { class: "muted mt-8", text: "Leave unticked to apply the new policy to new findings only." }),
      el("div", { class: "row flex-end mt-8" }, saveBtn),
    ),
  );

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const overrides = [...overrideRows.querySelectorAll("tr")].map((r) => r._read());
    const bad = overrides.find((o) => !o.product_id || !(o.days > 0));
    if (bad) {
      toast({ title: "Check the overrides", message: "Each override needs a product and a number of days.", variant: "warning" });
      return;
    }
    const payload = {
      global: Object.fromEntries(SEVERITIES.map((s) => [s, Number(globalInputs[s].value)])),
      overrides,
      due_soon_days: Number(dueSoonInput.value),
    };
    saveBtn.disabled = true;
    try {
      const res = await updateSlaPolicy(payload, { recomputeOpen: recomputeBox.checked });
      const n = res?.recomputed_count;
      toast({
        title: "SLA policy saved",
        message: typeof n === "number" ? `Due dates recalculated for ${n} open finding${n === 1 ? "" : "s"}.` : "Applies to new findings.",
        variant: "success",
      });
    } catch (err) {
      toast({ title: "Save failed", message: err?.message || "Unable to save the policy", variant: "error" });
    } finally {
      saveBtn.disabled = false;
    }
  });

  return el("div", { class: "flex-col-12" },
    el("div", { class: "card" },
      el("div", { class: "page-header" },
        el("div", { class: "flex-col" },
          el("h1", { class: "page-title", text: "SLA policy" }),
          el("p", { class: "muted", text: "How long each severity has before a finding is overdue." }),
        ),
      ),
    ),
    form,
  );
}
