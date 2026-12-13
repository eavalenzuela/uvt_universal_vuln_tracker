import { el } from "../../ui/dom/el.js";
import { navigate } from "../../router/router.js";
import { getState } from "../../state/store.js";
import { canWrite, isAdmin } from "../../state/permissions.js";
import { toast } from "../../ui/components/toast.js";
import { confirmModal } from "../../ui/components/modal.js";
import { getProduct, updateProduct, createProductVersion, deleteProduct, listProductVulnerabilities } from "../../api/products.js";
import { listComponents } from "../../api/components.js";
import { kevBadge, severityBadge, slaBadge } from "../../features/vulnerabilities/view/vulnShared.js";
import { sbomImportDialog, scanImportDialog } from "../../features/imports/importDialogs.js";

function fmtDate(value) {
  return value ? value.slice(0, 10) : "-";
}

function ownerLabel(owner) {
  return owner?.full_name || owner?.username || owner?.email || `User ${owner?.id || "-"}`;
}

function renderVersionVulns(version, entry) {
  const items = entry?.items || [];
  const affected = items.filter((r) => r.affected);
  const notAffected = items.length - affected.length;
  const summary = [
    affected.length ? `${affected.length} affecting` : "none affecting",
    notAffected ? `${notAffected} assessed not affected` : null,
    entry?.deployed_systems ? `runs on ${entry.deployed_systems} system${entry.deployed_systems === 1 ? "" : "s"}` : null,
  ].filter(Boolean).join(" \u00b7 ");
  return el("details", { class: "mb-12", open: affected.length ? "open" : null },
    el("summary", {}, el("span", { class: "font-semibold", text: `Version ${version.version}` }), el("span", { class: "muted", text: ` \u00b7 ${summary}` })),
    !items.length
      ? el("div", { class: "muted mt-8", text: "No vulnerabilities recorded for this version." })
      : el("table", { class: "table w-full mt-8" },
          el("thead", {}, el("tr", {},
            el("th", { text: "Vulnerability" }), el("th", { text: "Severity" }), el("th", { text: "Status" }),
            el("th", { text: "Fixed in" }), el("th", { text: "Owner" }), el("th", { text: "Fix by" }))),
          el("tbody", {}, ...items.map((r) => el("tr", { class: r.affected ? "" : "muted" },
            el("td", {}, el("a", { href: `#/vulnerabilities/${r.vulnerability.id}`, text: r.vulnerability.cve_id || r.vulnerability.title }),
              r.vulnerability.cve_id ? el("div", { class: "muted text-sm text-truncate", text: r.vulnerability.title || "" }) : null),
            el("td", {}, el("div", { class: "row gap-6 items-center" }, severityBadge(r.vulnerability.severity), kevBadge(r.vulnerability))),
            el("td", { text: r.affected ? (r.mitigation_status || "Not Started") : "Not affected" }),
            el("td", { text: r.fixed_in_version || "-" }),
            el("td", { text: r.owner?.username || "-" }),
            el("td", {}, r.sla_due_at && r.affected
              ? el("div", { class: "row gap-6 items-center" }, el("span", { text: fmtDate(r.sla_due_at) }), slaBadge(r.sla_state))
              : el("span", { class: "muted", text: "-" })),
          )))),
  );
}

export async function ProductDetailView(params = {}) {
  const productId = Number(params?.id);
  if (!Number.isFinite(productId) || productId <= 0) {
    return el("div", { class: "card" }, el("h1", { class: "page-title", text: "Product detail" }), el("p", { text: "Invalid product id." }));
  }

  const state = getState();
  const editable = canWrite(state);
  const adminUser = isAdmin(state);

  const root = el("div", { class: "stack" });
  const header = el(
    "div",
    { class: "card" },
    el("div", { class: "row flex-between gap-8 flex-wrap" },
      el("h1", { class: "page-title", text: "Product detail" }),
      el("button", { class: "btn", type: "button", onClick: () => navigate("/products") }, "Back to products"),
    ),
  );
  const content = el("div", { class: "card" }, el("p", { class: "muted", text: "Loading product..." }));

  async function render() {
    content.innerHTML = "";
    content.appendChild(el("p", { class: "muted", text: "Loading product..." }));

    try {
      const product = await getProduct(productId);

      const versions = product.versions || [];
      const sortedVersions = [...versions].sort((a, b) => (a.version || "").localeCompare(b.version || "", undefined, { numeric: true }));

      const componentsByVersion = await Promise.all(
        sortedVersions.map(async (version) => {
          try {
            const rows = await listComponents(version.id);
            return [version.id, rows || []];
          } catch {
            return [version.id, []];
          }
        }),
      );
      const componentMap = new Map(componentsByVersion);

      // One request for every version's vulnerabilities (it used to be one
      // search per component).
      const vulnPayload = await listProductVulnerabilities(productId).catch(() => ({ versions: [] }));
      const vulnsByVersion = new Map((vulnPayload?.versions || []).map((entry) => [entry.product_version_id, entry]));

      const editBtn = el("button", { class: "btn", type: "button" }, "Edit product");
      const addVersionBtn = el("button", { class: "btn", type: "button" }, "Add version");

      const editSection = el("div", { class: "card mt-8", style: "display:none;" });
      const addVersionSection = el("div", { class: "card mt-8", style: "display:none;" });

      if (editable) {
        const nameInput = el("input", { class: "input", value: product.name || "", required: "true" });
        const descInput = el("textarea", { class: "input", rows: "3" });
        descInput.value = product.description || "";
        const saveBtn = el("button", { class: "btn primary", type: "submit" }, "Save changes");
        const cancelBtn = el("button", { class: "btn", type: "button" }, "Cancel");

        const editForm = el(
          "form",
          { class: "flex-col-8" },
          el("h3", { text: "Edit product" }),
          el("div", {}, el("div", { class: "muted", text: "Name" }), nameInput),
          el("div", {}, el("div", { class: "muted", text: "Description" }), descInput),
          el("div", { class: "row flex-end gap-8" }, cancelBtn, saveBtn),
        );

        editForm.addEventListener("submit", async (event) => {
          event.preventDefault();
          const nextName = nameInput.value.trim();
          if (!nextName) {
            toast({ title: "Name required", message: "Enter a product name." });
            return;
          }
          saveBtn.disabled = true;
          saveBtn.textContent = "Saving\u2026";
          try {
            await updateProduct(productId, { name: nextName, description: descInput.value.trim() || undefined });
            toast({ title: "Product updated", message: `${nextName} saved.` });
            await render();
          } catch (err) {
            toast({ title: "Update failed", message: err?.message || "Unable to save product" });
          } finally {
            saveBtn.disabled = false;
            saveBtn.textContent = "Save";
          }
        });

        cancelBtn.addEventListener("click", () => {
          editSection.style.display = "none";
        });

        editSection.appendChild(editForm);

        const versionInput = el("input", { class: "input", placeholder: "Version label", required: "true" });
        const releaseInput = el("input", { class: "input", type: "date" });
        const activeInput = el("input", { type: "checkbox", checked: true });
        const addBtn = el("button", { class: "btn primary", type: "submit" }, "Create version");

        const versionForm = el(
          "form",
          { class: "flex-col-8" },
          el("h3", { text: "Add version" }),
          el("div", {}, el("div", { class: "muted", text: "Version" }), versionInput),
          el("div", {}, el("div", { class: "muted", text: "Release date" }), releaseInput),
          el("label", { class: "row gap-8" }, activeInput, el("span", { text: "Active" })),
          el("div", { class: "row flex-end" }, addBtn),
        );

        versionForm.addEventListener("submit", async (event) => {
          event.preventDefault();
          const version = versionInput.value.trim();
          if (!version) {
            toast({ title: "Version required", message: "Enter a version label." });
            return;
          }
          addBtn.disabled = true;
          addBtn.textContent = "Creating\u2026";
          try {
            await createProductVersion(productId, {
              version,
              release_date: releaseInput.value || undefined,
              is_active: !!activeInput.checked,
            });
            toast({ title: "Version added", message: `${version} created.` });
            await render();
          } catch (err) {
            toast({ title: "Failed", message: err?.message || "Unable to create version" });
          } finally {
            addBtn.disabled = false;
            addBtn.textContent = "Create version";
          }
        });

        addVersionSection.appendChild(versionForm);

        editBtn.addEventListener("click", () => {
          editSection.style.display = editSection.style.display === "none" ? "block" : "none";
        });
        addVersionBtn.addEventListener("click", () => {
          addVersionSection.style.display = addVersionSection.style.display === "none" ? "block" : "none";
        });
      } else {
        editBtn.disabled = true;
        addVersionBtn.disabled = true;
      }

      const deleteBtn = el("button", { class: "btn text-danger", type: "button" }, "Delete product");
      if (adminUser) {
        deleteBtn.addEventListener("click", async () => {
          if (!(await confirmModal({ title: "Delete product", message: `Delete ${product.name}? This cannot be undone.`, confirmText: "Delete", danger: true }))) return;
          try {
            await deleteProduct(productId);
            toast({ title: "Product deleted", message: `${product.name} removed.` });
            navigate("/products");
          } catch (err) {
            toast({ title: "Delete failed", message: err?.message || "Unable to delete product" });
          }
        });
      } else {
        deleteBtn.disabled = true;
      }

      const versionTableBody = el("tbody", {});
      if (!sortedVersions.length) {
        versionTableBody.appendChild(el("tr", {}, el("td", { colspan: "7", class: "muted", text: "No versions yet." })));
      } else {
        sortedVersions.forEach((version, index) => {
          const prev = sortedVersions[index - 1];
          const diffLink = prev
            ? el("button", {
                class: "btn",
                type: "button",
                onClick: () => navigate(`/products/component-diff?from=${prev.id}&to=${version.id}`),
              }, "Inspect component diff")
            : el("span", { class: "muted", text: "N/A" });
          const graphLink = el("button", {
            class: "btn",
            type: "button",
            onClick: () => navigate(`/products/${productId}/versions/${version.id}/dependency-graph`),
          }, "View dependency graph");

          const importButtons = editable
            ? [
              el("button", {
                class: "btn", type: "button",
                onClick: async () => { if (await sbomImportDialog(version, { productName: product.name })) render(); },
              }, "Import SBOM"),
              el("button", {
                class: "btn", type: "button",
                onClick: async () => { if (await scanImportDialog({ productVersionId: version.id })) render(); },
              }, "Import scan"),
            ]
            : [];

          versionTableBody.appendChild(
            el("tr", {},
              el("td", { text: version.version || "-" }),
              el("td", { text: fmtDate(version.release_date) }),
              el("td", { text: version.is_active ? "Active" : "Inactive" }),
              el("td", { text: String((componentMap.get(version.id) || []).length) }),
              el("td", { text: String(vulnsByVersion.get(version.id)?.affected_count ?? 0) }),
              el("td", { text: String(vulnsByVersion.get(version.id)?.deployed_systems ?? 0) }),
              el("td", {}, el("div", { class: "row gap-6 flex-wrap" }, diffLink, graphLink, ...importButtons)),
            ),
          );
        });
      }

      content.innerHTML = "";
      content.append(
        el("div", { class: "row flex-between flex-wrap gap-8" },
          el("div", {},
            el("h2", { text: product.name }),
            product.description ? el("p", { class: "muted", text: product.description }) : el("p", { class: "muted", text: "No description provided." }),
          ),
          el("div", { class: "row gap-8 flex-wrap" }, editBtn, addVersionBtn, adminUser ? deleteBtn : null),
        ),
        editSection,
        addVersionSection,
        el("div", { class: "card mt-12" },
          el("h3", { text: "Metadata" }),
          el("div", { class: "row gap-12 flex-wrap" },
            el("div", {}, el("div", { class: "muted", text: "Created" }), el("div", { text: fmtDate(product.created_at) })),
            el("div", {}, el("div", { class: "muted", text: "Updated" }), el("div", { text: fmtDate(product.updated_at) })),
            el("div", {}, el("div", { class: "muted", text: "Owners" }), el("div", { text: (product.owners || []).map(ownerLabel).join(", ") || "None" })),
          ),
        ),
        el("div", { class: "card mt-12" },
          el("h3", { text: "Versions" }),
          el("table", { class: "table w-full" },
            el("thead", {}, el("tr", {},
              el("th", { text: "Version" }),
              el("th", { text: "Release" }),
              el("th", { text: "Status" }),
              el("th", { text: "Components" }),
              el("th", { text: "Vulnerabilities" }),
              el("th", { text: "Runs on" }),
              el("th", { text: "Actions" }),
            )),
            versionTableBody,
          ),
        ),
        el("div", { class: "card mt-12" },
          el("h3", { text: "Components by version" }),
          ...sortedVersions.map((version) => {
            const rows = componentMap.get(version.id) || [];
            return el("div", { class: "mb-12" },
              el("div", { class: "font-semibold" }, `Version ${version.version}`),
              !rows.length
                ? el("div", { class: "muted", text: "No components loaded." })
                : el("div", { class: "flex-col-6" },
                    ...rows.slice(0, 30).map((component) =>
                      el("div", { class: "detail-border" },
                        el("div", { text: `${component.ecosystem || "pkg"} • ${component.name} ${component.version || ""}` }),
                        component.dependencies?.length
                          ? el("div", { class: "muted", text: `${component.dependencies.length} dependency links` })
                          : el("div", { class: "muted", text: "No dependency links" }),
                      ),
                    ),
                  ),
            );
          }),
        ),
        el("div", { class: "card mt-12" },
          el("h3", { text: "Vulnerabilities by version" }),
          el("p", { class: "muted", text: "What each version contains, from SBOM matching or linked by hand on the vulnerability. Owner and fix-by date are optional." }),
          ...[...sortedVersions].reverse().map((version) => renderVersionVulns(version, vulnsByVersion.get(version.id))),
        ),
      );
    } catch (err) {
      content.innerHTML = "";
      content.append(
        el("h2", { text: "Unable to load product" }),
        el("p", { class: "muted", text: err?.message || "Product details are unavailable." }),
      );
    }
  }

  root.append(header, content);
  await render();
  return root;
}
