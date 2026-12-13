import { el } from "../dom/el.js";

// How long each kind stays up. Errors stay long enough to read and act on.
const DURATIONS = { info: 4000, success: 4000, warning: 6000, error: 9000 };

// ~200 call sites predate `variant`; infer it from the title so failures
// stop looking exactly like successes. An explicit variant always wins.
const ERROR_TITLE = /\b(fail(ed|ure)?|error|unable|denied|invalid|expired|not allowed)\b/i;
const WARNING_TITLE = /\b(required|missing|select|cancelled|unavailable)\b/i;

export function inferVariant(title) {
  if (ERROR_TITLE.test(title)) return "error";
  if (WARNING_TITLE.test(title)) return "warning";
  return "info";
}

export function toast({ title = "Notice", message = "", ms, variant } = {}) {
  const root = document.getElementById("toast-root");
  if (!root) return;

  const kind = DURATIONS[variant] ? variant : inferVariant(title);
  const isError = kind === "error";

  let timer = null;
  const dismiss = () => {
    if (timer) window.clearTimeout(timer);
    node.remove();
  };

  const node = el("div", {
    class: `toast toast-${kind}`,
    // Errors interrupt screen readers; everything else waits its turn.
    role: isError ? "alert" : "status",
    "aria-live": isError ? "assertive" : "polite",
  },
    el("div", { class: "toast-body" },
      el("div", { class: "title", text: title }),
      message ? el("div", { class: "msg", text: message }) : null,
    ),
    el("button", { class: "toast-close", type: "button", "aria-label": "Dismiss notification", onClick: dismiss }, "×"),
  );

  root.appendChild(node);

  // Keep a pile-up bounded: drop the oldest beyond five.
  while (root.children.length > 5) root.firstElementChild.remove();

  const start = () => { timer = window.setTimeout(dismiss, ms ?? DURATIONS[kind]); };
  // Pause while hovered so a long message can be read.
  node.addEventListener("mouseenter", () => { if (timer) window.clearTimeout(timer); });
  node.addEventListener("mouseleave", start);
  start();
}
