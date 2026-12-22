// Create/edit dialog for a system (shared by the list and detail pages).
import { listActiveUsers } from "../../api/users.js";
import { formModal } from "../../ui/components/modal.js";
import { getState } from "../../state/store.js";
import { isAdmin } from "../../state/permissions.js";
import { createSystem, updateSystem } from "../../api/systems.js";
import { CRITICALITIES, ENVIRONMENTS, SYSTEM_TYPES, capitalize } from "../../features/findings/findingShared.js";

const splitList = (text) => String(text || "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

/** Form values -> API payload (pure; exported for tests). */
export function systemPayload(values, { creating }) {
  const payload = {
    name: values.name.trim(),
    system_type: values.system_type,
    hostname: values.hostname.trim() || null,
    fqdn: values.fqdn.trim() || null,
    ip_addresses: splitList(values.ip_addresses),
    image_ref: values.image_ref.trim() || null,
    environment: values.environment || null,
    criticality: values.criticality || null,
    tags: splitList(values.tags),
    description: values.description.trim() || null,
    cloud_provider: values.cloud_provider.trim() || null,
    cloud_account_id: values.cloud_account_id.trim() || null,
    cloud_region: values.cloud_region.trim() || null,
    cloud_resource_id: values.cloud_resource_id.trim() || null,
  };
  if (values.owner_id !== undefined) payload.owner_id = values.owner_id ? Number(values.owner_id) : null;
  if (creating && values.team_id) payload.team_id = Number(values.team_id);
  return payload;
}

/** Opens the dialog; resolves to the saved system, or null if cancelled. */
export async function systemDialog(system = null) {
  const state = getState();
  const teams = state?.session?.teams || [];
  const creating = !system;
  const fields = [
    { name: "name", label: "Name", required: true, value: system?.name || "", placeholder: "e.g. web-01, payments-api" },
    { name: "system_type", label: "Type", type: "select", value: system?.system_type || "host", options: SYSTEM_TYPES },
  ];
  if (creating && (teams.length > 1 || isAdmin(state)) && teams.length) {
    fields.push({ name: "team_id", label: "Team", type: "select", value: state.session.currentTeamId ?? teams[0].id,
      options: teams.map((t) => ({ value: t.id, label: t.name })), help: "Findings on this system belong to this team." });
  }
  const data = await listActiveUsers().catch(() => null);
  if (data) {
    const users = Array.isArray(data) ? data : data.items || [];
    if (system?.owner && !users.some((u) => u.id === system.owner.id)) users.push(system.owner);
    fields.push({ name: "owner_id", label: "Owner", type: "select", value: system?.owner?.id || "",
      options: [{ value: "", label: "Unassigned" }, ...users.map((u) => ({ value: u.id, label: u.username }))] });
  }
  fields.push(
    { name: "hostname", label: "Hostname", value: system?.hostname || "" },
    { name: "fqdn", label: "FQDN", value: system?.fqdn || "",
      help: "Scanner imports match systems by FQDN or hostname, images by reference, cloud resources by ARN." },
    { name: "ip_addresses", label: "IP addresses", value: (system?.ip_addresses || []).join(", "), placeholder: "10.0.0.5, 10.0.0.6" },
    { name: "image_ref", label: "Image reference", value: system?.image_ref || "", placeholder: "registry/repo:tag or @sha256:..." },
    { name: "environment", label: "Environment", type: "select", value: system?.environment || "",
      options: [{ value: "", label: "Not set" }, ...ENVIRONMENTS.map((e) => ({ value: e, label: capitalize(e) }))] },
    { name: "criticality", label: "Criticality", type: "select", value: system?.criticality || "",
      options: [{ value: "", label: "Not set" }, ...CRITICALITIES.map((c) => ({ value: c, label: capitalize(c) }))] },
    { name: "tags", label: "Tags", value: (system?.tags || []).join(", "), placeholder: "pci, internet-facing" },
    { name: "cloud_provider", label: "Cloud provider", value: system?.cloud_provider || "", placeholder: "aws" },
    { name: "cloud_account_id", label: "Cloud account", value: system?.cloud_account_id || "" },
    { name: "cloud_region", label: "Cloud region", value: system?.cloud_region || "" },
    { name: "cloud_resource_id", label: "Resource ID / ARN", value: system?.cloud_resource_id || "" },
    { name: "description", label: "Description", type: "textarea", rows: 3, value: system?.description || "" },
  );
  return formModal({
    title: creating ? "Add system" : `Edit ${system.name}`,
    message: creating ? "A host, image, container, service or cloud resource that can have findings. Imports create systems automatically; add one by hand for anything no scanner covers." : "",
    confirmText: creating ? "Add system" : "Save",
    wide: true,
    fields,
    validate: (v) => (v.name.trim() ? null : "Give the system a name."),
    onSubmit: (v) => (creating ? createSystem(systemPayload(v, { creating })) : updateSystem(system.id, systemPayload(v, { creating }))),
  });
}
