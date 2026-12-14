import { el } from "../dom/el.js";
import { logout } from "../../api/auth.js";
import { listNotifications, markAllNotificationsRead, markNotificationRead, notificationLink } from "../../api/notifications.js";
import { getState, logoutSession, markAllNotificationsReadLocal, setCurrentTeam, setNotifications } from "../../state/store.js";
import { isAuthed } from "../../state/permissions.js";
import { navigate, route } from "../../router/router.js";
import { toggleTheme } from "../../state/theme.js";
import { globalSearch } from "../../api/search.js";

let dropdownOpen = false;
let searchTimer = null;
let searchDropdownOpen = false;
let searchOutsideClickBound = false;
let currentSearchWrap = null;

export function closeNotificationDropdown() {
  dropdownOpen = false;
}

function relativeTime(value) {
  if (!value) return "";
  const delta = Date.now() - new Date(value).getTime();
  if (Number.isNaN(delta)) return "";
  const mins = Math.floor(delta / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

async function refreshNotificationPreview() {
  try {
    const payload = await listNotifications({ page: 1, page_size: 10 });
    setNotifications(payload);
  } catch {
    // Header should remain stable if notifications load fails.
  }
}

// Built once per session and re-attached on every header render. The header
// re-renders on every store change — including each live event — and used to
// rebuild the search box each time, wiping whatever the user was typing.
function buildSearchWrap() {
  const searchWrap = el("div", { class: "header-search" });
  const searchInput = el("input", {
    class: "input header-search-input",
    type: "search",
    placeholder: "Search vulnerabilities, products\u2026",
    "aria-label": "Global search",
    "data-global-search": "true",
  });

  const resultsPanel = el("div", { class: "card search-results-dropdown hidden" });

  let currentQuery = "";

  function closeSearchDropdown() {
    searchDropdownOpen = false;
    resultsPanel.classList.add("hidden");
  }

  function renderResults(data) {
    resultsPanel.innerHTML = "";
    const components = data.components || [];
    const total = data.vulnerabilities.length + data.products.length + components.length + data.comments.length;
    if (!total) {
      resultsPanel.appendChild(el("div", { class: "muted p-10" }, "No results found."));
      return;
    }

    if (data.vulnerabilities.length) {
      resultsPanel.appendChild(el("div", { class: "text-label p-8" }, "Vulnerabilities"));
      data.vulnerabilities.forEach((v) => {
        resultsPanel.appendChild(el("button", {
          class: "btn w-full text-left",
          style: "border-radius:0; display:block;",
          onclick: () => { closeSearchDropdown(); navigate(`/vulnerabilities/${v.id}`); },
        }, `${v.cve_id || `#${v.id}`} — ${v.title}`));
      });
    }

    if (data.products.length) {
      resultsPanel.appendChild(el("div", { class: "text-label p-8" }, "Products"));
      data.products.forEach((p) => {
        resultsPanel.appendChild(el("button", {
          class: "btn w-full text-left",
          style: "border-radius:0; display:block;",
          onclick: () => { closeSearchDropdown(); navigate(`/products/${p.id}`); },
        }, p.name));
      });
    }

    if (components.length) {
      resultsPanel.appendChild(el("div", { class: "text-label p-8" }, "Components"));
      components.forEach((c) => {
        const label = [
          `${c.name}${c.version ? `@${c.version}` : ""}`,
          c.ecosystem ? `(${c.ecosystem})` : "",
          c.product_name ? `— ${c.product_name}` : "",
        ].filter(Boolean).join(" ");
        resultsPanel.appendChild(el("button", {
          class: "btn w-full text-left",
          style: "border-radius:0; display:block;",
          onclick: () => { closeSearchDropdown(); navigate(`/products/${c.product_id}`); },
        }, label));
      });
    }

    if (data.comments.length) {
      resultsPanel.appendChild(el("div", { class: "text-label p-8" }, "Comments"));
      data.comments.forEach((c) => {
        resultsPanel.appendChild(el("button", {
          class: "btn w-full text-left",
          style: "border-radius:0; display:block;",
          onclick: () => { closeSearchDropdown(); navigate(`/vulnerabilities/${c.vulnerability_id}`); },
        }, `${c.author}: ${c.body}`));
      });
    }
  }

  searchInput.addEventListener("input", () => {
    const q = searchInput.value.trim();
    if (searchTimer) clearTimeout(searchTimer);
    if (q.length < 2) { closeSearchDropdown(); return; }
    searchTimer = setTimeout(async () => {
      if (q === currentQuery) return;
      currentQuery = q;
      try {
        const data = await globalSearch(q);
        searchDropdownOpen = true;
        resultsPanel.classList.remove("hidden");
        renderResults(data);
      } catch { /* ignore */ }
    }, 300);
  });

  searchInput.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeSearchDropdown();
  });

  // Close search results when clicking outside. Bind the document listener
  // only once — renderHeader runs on every theme/team/route change, so adding
  // a listener here each time leaked one per render. It reads the always-current
  // search wrap via a module-level ref instead of closing over this render's.
  if (!searchOutsideClickBound) {
    searchOutsideClickBound = true;
    document.addEventListener("click", (e) => {
      if (searchDropdownOpen && currentSearchWrap && !currentSearchWrap.contains(e.target)) {
        searchDropdownOpen = false;
        currentSearchWrap.querySelector(".search-results-dropdown")?.classList.add("hidden");
      }
    });
  }

  searchWrap.appendChild(searchInput);
  searchWrap.appendChild(resultsPanel);
  return searchWrap;
}

export function renderHeader() {
  const root = document.getElementById("app-header");
  if (!root) return;
  // Capture search focus before clearing: detaching the box moves focus away.
  const active = document.activeElement;
  const hadFocus = Boolean(currentSearchWrap && active && currentSearchWrap.contains(active));
  const selection = hadFocus && typeof active.selectionStart === "number"
    ? [active.selectionStart, active.selectionEnd]
    : null;
  root.innerHTML = "";

  const state = getState();
  const authed = isAuthed(state);
  const user = state?.session?.user;

  const sidebarToggle = el("button", {
    class: "sidebar-toggle",
    "aria-label": "Toggle sidebar",
    onclick: () => {
      const sidebar = document.getElementById("app-sidebar");
      if (sidebar) sidebar.classList.toggle("open");
    },
  }, "\u2630");

  const left = el("div", { class: "flex-row-8" }, sidebarToggle, el("div", { class: "brand" }, "UVT"));
  const right = el("div", { class: "row gap-8" });

  const isLight = document.documentElement.getAttribute("data-theme") === "light";
  const themeBtn = el("button", {
    class: "btn theme-toggle",
    title: isLight ? "Switch to dark theme" : "Switch to light theme",
    "aria-label": isLight ? "Switch to dark theme" : "Switch to light theme",
    onclick: () => {
      toggleTheme();
      renderHeader();
    },
  }, isLight ? "\u263E" : "\u2600");
  right.appendChild(themeBtn);

  if (authed) {
    const teams = state?.session?.teams || [];
    const currentTeamId = state?.session?.currentTeamId;
    const isAdmin = user?.role === "Admin";
    if (teams.length >= 2 || (isAdmin && teams.length >= 1)) {
      const selector = el("select", {
        class: "input team-selector",
        "aria-label": "Active team",
        title: "Active team",
        onchange: (ev) => {
          const val = Number(ev.target.value);
          if (Number.isInteger(val)) {
            setCurrentTeam(val);
            // Re-render the current route so data reloads under the new team.
            // navigate() to the same hash is a no-op (no hashchange fires), so
            // re-run the router directly.
            route();
          }
        },
      });
      teams.forEach((t) => {
        const opt = el("option", { value: String(t.id) }, t.name + (t.is_my_default ? " (my default)" : ""));
        if (t.id === currentTeamId) opt.selected = true;
        selector.appendChild(opt);
      });
      right.appendChild(selector);
    } else if (!teams.length && !isAdmin) {
      // Nobody joins a team automatically: until an Admin adds them, a user
      // sees the CVE catalog only. Say so instead of showing empty pages.
      right.appendChild(el("a", {
        class: "badge badge-medium no-team-chip",
        href: "#/settings",
        "data-testid": "no-team-chip",
        title: "You are not in any team yet, so products, systems and findings are empty. Ask an Admin to add you to one.",
      }, "No team yet"));
    }

    const unreadCount = state?.notifications?.unreadCount || 0;
    const notificationButton = el(
      "button",
      {
        class: "btn",
        title: "Notifications",
        "aria-label": `Notifications${unreadCount ? `, ${unreadCount} unread` : ""}`,
        "aria-expanded": String(dropdownOpen),
        "aria-haspopup": "true",
        onclick: async () => {
          dropdownOpen = !dropdownOpen;
          if (dropdownOpen) await refreshNotificationPreview();
          renderHeader();
        },
      },
      `Notifications${unreadCount ? ` (${unreadCount})` : ""}`,
    );

    right.appendChild(notificationButton);

    if (dropdownOpen) {
      const items = (state?.notifications?.items || []).slice(0, 5);
      const dropdown = el("div", {
        class: "card notification-dropdown",
        role: "menu",
        "aria-label": "Notifications",
        tabindex: "-1",
      });
      dropdown.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
          dropdownOpen = false;
          renderHeader();
          return;
        }
        if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          e.preventDefault();
          const focusable = [...dropdown.querySelectorAll("button")];
          const idx = focusable.indexOf(document.activeElement);
          const next = e.key === "ArrowDown" ? idx + 1 : idx - 1;
          if (focusable[next]) focusable[next].focus();
        }
      });
      requestAnimationFrame(() => {
        const first = dropdown.querySelector("button");
        if (first) first.focus();
      });
      dropdown.appendChild(el("div", { class: "row p-10" },
        el("strong", {}, "Notification Center"),
        el("div", { class: "spacer" }),
        el("button", {
          class: "btn",
          onclick: async () => {
            await markAllNotificationsRead();
            markAllNotificationsReadLocal();
            renderHeader();
          },
        }, "Mark all read"),
      ));

      if (!items.length) {
        dropdown.appendChild(el("div", { class: "muted", style: "padding: 0 10px 10px;" }, "No notifications."));
      } else {
        items.forEach((item) => {
          dropdown.appendChild(
            el("button", {
              role: "menuitem",
              class: `btn w-full text-left ${item.is_read ? "notification-item-read" : "notification-item-unread"}`,
              style: "border-radius:0; display:block;",
              onclick: async () => {
                if (!item.is_read && item.id) {
                  await markNotificationRead(item.id, true);
                  await refreshNotificationPreview();
                }
                dropdownOpen = false;
                renderHeader();
                const target = notificationLink(item);
                if (target) navigate(target);
              },
            },
            `${item.message || "Notification"} ${relativeTime(item.created_at) ? `· ${relativeTime(item.created_at)}` : ""}`),
          );
        });
      }

      dropdown.appendChild(el("div", { class: "p-10" },
        el("button", { class: "btn", onclick: () => { dropdownOpen = false; renderHeader(); navigate('/notifications'); } }, "Open full page"),
      ));
      right.appendChild(dropdown);
    }

    right.appendChild(el("div", { class: "muted header-username" }, `${user?.username || "user"} (${user?.role || "?"})`));
    right.appendChild(el("button", {
      class: "btn",
      onclick: async () => {
        try {
          const refreshToken = getState()?.session?.refreshToken;
          if (refreshToken) {
            await logout(refreshToken);
          }
        } catch {
          // clear local session regardless of backend availability
        }
        dropdownOpen = false;
        logoutSession();
        navigate("/login");
      }
    }, "Logout"));
  } else {
    dropdownOpen = false;
    right.appendChild(el("button", { class: "btn", onclick: () => navigate("/login") }, "Login"));
  }

  const center = el("div", { class: "spacer" });

  if (authed) {
    if (!currentSearchWrap) currentSearchWrap = buildSearchWrap();
    center.appendChild(currentSearchWrap);
  } else {
    // Logged out: drop the old box so the next session starts empty.
    currentSearchWrap = null;
  }

  root.appendChild(el("div", { class: "row" }, left, center, right));
  // Restore only once the box is back in the document.
  if (authed && hadFocus) {
    active.focus();
    if (selection) active.setSelectionRange(...selection);
  }
}
