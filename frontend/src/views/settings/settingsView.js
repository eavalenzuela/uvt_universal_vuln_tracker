import { el } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { getMyPreferences, updateMyPreferences } from "../../api/userPreferences.js";
import { renderMfaSection } from "./mfaSection.js";
import { listMyTeams, setMyDefaultTeam } from "../../api/teams.js";
import { setSessionTeams } from "../../state/store.js";
import { SKINS, normalizeSkin, setSkin } from "../../state/skin.js";

const THEMES = [
  { value: "auto", label: "Match system" },
  { value: "light", label: "Light" },
  { value: "dark", label: "Dark" },
];

const DIGESTS = [
  { value: "off", label: "Off" },
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
];

const COMMON_TIMEZONES = [
  "UTC",
  "America/Los_Angeles",
  "America/Denver",
  "America/Chicago",
  "America/New_York",
  "Europe/London",
  "Europe/Berlin",
  "Europe/Athens",
  "Asia/Tokyo",
  "Australia/Sydney",
];

function selectInput(id, label, options, value) {
  const select = el("select", { class: "input", id });
  for (const opt of options) {
    const optEl = el("option", { value: opt.value }, opt.label);
    if (opt.value === value) optEl.setAttribute("selected", "true");
    select.appendChild(optEl);
  }
  return el(
    "label",
    { class: "flex-col", style: "gap:4px" },
    el("span", { class: "muted" }, label),
    select,
  );
}

function checkboxInput(id, label, checked) {
  const cb = el("input", { type: "checkbox", id });
  if (checked) cb.setAttribute("checked", "true");
  return el(
    "label",
    { class: "row gap-8 items-center", style: "padding:4px 0" },
    cb,
    el("span", {}, label),
  );
}

export async function SettingsView() {
  const page = el("div", { class: "flex-col-10 p-16", style: "max-width:720px" });
  page.appendChild(el("h1", { class: "page-title m-0" }, "Settings"));
  page.appendChild(el("p", { class: "muted m-0" }, "Your personal preferences. Saved per account."));

  const status = el("div", { class: "muted" }, "Loading…");
  page.appendChild(status);

  let prefs;
  try {
    prefs = await getMyPreferences();
  } catch (err) {
    status.textContent = `Failed to load preferences: ${err?.message || "unknown error"}`;
    return page;
  }
  status.remove();

  const tzOptions = [...new Set([prefs.timezone, ...COMMON_TIMEZONES])].map((tz) => ({
    value: tz,
    label: tz,
  }));

  const tzField = selectInput("pref-timezone", "Timezone", tzOptions, prefs.timezone);
  const themeField = selectInput("pref-theme", "Theme", THEMES, prefs.theme);
  const skinField = selectInput("pref-skin", "Skin", SKINS, normalizeSkin(prefs.skin));
  const skinHelp = el("p", { class: "muted m-0 text-sm", "data-testid": "skin-help" });
  const describeSkin = () => {
    const chosen = SKINS.find((s) => s.value === skinField.querySelector("#pref-skin").value);
    skinHelp.textContent = chosen?.description || "";
  };
  skinField.querySelector("#pref-skin").addEventListener("change", describeSkin);
  describeSkin();
  const digestField = selectInput("pref-digest", "Email digest", DIGESTS, prefs.email_digest_frequency);

  const notifyMention = checkboxInput("pref-notify-mention", "Notify me when mentioned", prefs.notify_on_mention);
  const notifyAssignment = checkboxInput("pref-notify-assignment", "Notify me on vulnerability assignment", prefs.notify_on_assignment);
  const notifyWatch = checkboxInput("pref-notify-watch", "Notify me on watched vulnerability updates", prefs.notify_on_watched_vuln_update);
  const notifySla = checkboxInput("pref-notify-sla", "Notify me on SLA breach", prefs.notify_on_sla_breach);

  const saveBtn = el("button", { class: "btn primary", type: "submit" }, "Save preferences");

  const form = el(
    "form",
    { class: "flex-col-10 card p-16" },
    el("h3", { class: "m-0" }, "Display"),
    tzField,
    themeField,
    skinField,
    skinHelp,
    el("h3", { class: "m-0", style: "margin-top:16px" }, "Notifications"),
    notifyMention,
    notifyAssignment,
    notifyWatch,
    notifySla,
    digestField,
    el("div", { class: "row flex-end" }, saveBtn),
  );

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    saveBtn.disabled = true;
    const patch = {
      timezone: form.querySelector("#pref-timezone").value,
      theme: form.querySelector("#pref-theme").value,
      skin: form.querySelector("#pref-skin").value,
      email_digest_frequency: form.querySelector("#pref-digest").value,
      notify_on_mention: form.querySelector("#pref-notify-mention").checked,
      notify_on_assignment: form.querySelector("#pref-notify-assignment").checked,
      notify_on_watched_vuln_update: form.querySelector("#pref-notify-watch").checked,
      notify_on_sla_breach: form.querySelector("#pref-notify-sla").checked,
    };
    try {
      const saved = await updateMyPreferences(patch);
      setSkin(saved?.skin || patch.skin);
      toast({ title: "Preferences saved", message: "Your settings are up to date." });
    } catch (err) {
      toast({ title: "Save failed", message: err?.message || "Unable to save preferences." });
    } finally {
      saveBtn.disabled = false;
    }
  });

  page.appendChild(form);
  page.appendChild(await renderTeamsSection());
  page.appendChild(renderMfaSection());
  return page;
}

// Teams: which ones you are in, and which is your default (where new
// products, systems and advisories go when you don't pick a team). Nobody
// joins a team automatically: an Admin adds you, or your SSO groups do.
export async function renderTeamsSection({ list = listMyTeams, setDefault = setMyDefaultTeam } = {}) {
  const card = el("section", { class: "flex-col-10 card p-16", "data-testid": "settings-teams" },
    el("h3", { class: "m-0" }, "Teams"));
  let teams = [];
  try {
    teams = (await list())?.items || [];
  } catch (err) {
    card.appendChild(el("p", { class: "muted m-0" }, `Could not load your teams: ${err?.message || "unknown error"}`));
    return card;
  }
  if (!teams.length) {
    card.appendChild(el("p", { class: "m-0", "data-testid": "no-team-notice" },
      "You are not in any team yet, so you can browse the vulnerability catalog but have no products, " +
      "systems or findings. Ask an Admin to add you to a team."));
    return card;
  }
  card.appendChild(el("p", { class: "muted m-0" },
    "New products, systems and advisories go to your default team unless you pick another."));
  const current = teams.find((t) => t.is_my_default) || teams[0];
  const select = el("select", { id: "pref-default-team", class: "input", "aria-label": "Default team" },
    ...teams.map((t) => el("option", { value: String(t.id), selected: t.id === current.id }, t.name)));
  select.disabled = teams.length < 2;
  select.addEventListener("change", async () => {
    try {
      const fresh = await setDefault(Number(select.value));
      setSessionTeams(fresh?.items || [], fresh?.current_team_id ?? null);
      toast({ title: "Default team saved", message: "New records go to this team unless you pick another." });
    } catch (err) {
      toast({ title: "Save failed", message: err?.message || "Unable to change your default team." });
    }
  });
  card.appendChild(el("label", { class: "flex-col-4", for: "pref-default-team" },
    el("span", {}, "Default team"), select));
  return card;
}
