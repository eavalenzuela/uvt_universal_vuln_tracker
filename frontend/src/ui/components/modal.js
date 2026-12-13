import { el } from "../dom/el.js";

/**
 * Show a modal dialog that replaces window.prompt / window.confirm patterns.
 *
 * @param {object} opts
 * @param {string} opts.title          - Dialog heading
 * @param {string} [opts.message]      - Optional descriptive text
 * @param {string} [opts.defaultValue] - Pre-filled input value (omit for confirm-only dialogs)
 * @param {string} [opts.inputLabel]   - Label for the input field
 * @param {string} [opts.placeholder]  - Placeholder text for the input
 * @param {string} [opts.confirmText]  - Text for the confirm button (default "OK")
 * @param {string} [opts.cancelText]   - Text for the cancel button (default "Cancel")
 * @param {boolean} [opts.required]    - Whether a non-empty value is required
 * @returns {Promise<string|null>}     - Resolves with the input value, or null if cancelled
 */
export function promptModal({
  title = "Prompt",
  message = "",
  defaultValue = "",
  inputLabel = "",
  placeholder = "",
  confirmText = "OK",
  cancelText = "Cancel",
  required = false,
} = {}) {
  return new Promise((resolve) => {
    const backdrop = el("div", {
      class: "modal-backdrop",
      role: "dialog",
      "aria-modal": "true",
      "aria-label": title,
    });

    const input = el("input", {
      class: "input w-full",
      value: defaultValue,
      placeholder,
      "aria-label": inputLabel || title,
    });

    const errorEl = el("div", {
      class: "text-error modal-error",
    });

    const confirmBtn = el("button", { class: "btn primary", type: "submit" }, confirmText);
    const cancelBtn = el("button", { class: "btn", type: "button" }, cancelText);

    // Remember the trigger so focus can be restored when the dialog closes.
    const previouslyFocused = document.activeElement;

    function close(value) {
      backdrop.remove();
      document.removeEventListener("keydown", onKey);
      if (previouslyFocused && typeof previouslyFocused.focus === "function") {
        previouslyFocused.focus();
      }
      resolve(value);
    }

    function focusableNodes() {
      return Array.from(
        backdrop.querySelectorAll(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((node) => node.offsetParent !== null);
    }

    function onKey(e) {
      if (e.key === "Escape") {
        close(null);
        return;
      }
      if (e.key === "Tab") {
        // Trap focus inside the dialog so Tab can't escape to the page behind it.
        const nodes = focusableNodes();
        if (!nodes.length) return;
        const first = nodes[0];
        const last = nodes[nodes.length - 1];
        const active = document.activeElement;
        if (e.shiftKey && (active === first || !backdrop.contains(active))) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && (active === last || !backdrop.contains(active))) {
          e.preventDefault();
          first.focus();
        }
      }
    }

    cancelBtn.addEventListener("click", () => close(null));
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) close(null);
    });

    const form = el(
      "form",
      {
        class: "modal-panel modal-sm",
        style: "min-width:340px;max-width:480px;",
        onsubmit: (e) => {
          e.preventDefault();
          const val = input.value;
          if (required && !val.trim()) {
            errorEl.textContent = "This field is required.";
            input.focus();
            return;
          }
          close(val);
        },
      },
      el("h3", { class: "m-0" }, title),
      message ? el("p", { class: "muted m-0" }, message) : null,

      inputLabel
        ? el(
            "label",
            { class: "flex-col" },
            el("span", {}, inputLabel),
            input,
          )
        : input,
      errorEl,
      el(
        "div",
        { class: "row flex-end gap-8" },
        cancelBtn,
        confirmBtn,
      ),
    );

    backdrop.appendChild(form);
    document.body.appendChild(backdrop);
    document.addEventListener("keydown", onKey);
    input.focus();
    input.select();
  });
}

/**
 * Show a confirmation dialog that replaces window.confirm patterns.
 *
 * Unlike the native dialog it is theme-aware, focus-trapped, and announced to
 * assistive technology (see promptModal for the shared behaviors).
 *
 * @param {object} opts
 * @param {string} opts.title         - Dialog heading
 * @param {string} [opts.message]     - Descriptive text
 * @param {string} [opts.confirmText] - Text for the confirm button (default "Confirm")
 * @param {string} [opts.cancelText]  - Text for the cancel button (default "Cancel")
 * @param {boolean} [opts.danger]     - Style the confirm button as destructive
 * @returns {Promise<boolean>}        - Resolves true when confirmed, false otherwise
 */
export function confirmModal({
  title = "Confirm",
  message = "",
  confirmText = "Confirm",
  cancelText = "Cancel",
  danger = false,
} = {}) {
  return new Promise((resolve) => {
    const backdrop = el("div", {
      class: "modal-backdrop",
      role: "alertdialog",
      "aria-modal": "true",
      "aria-label": title,
    });

    const confirmBtn = el("button", { class: `btn ${danger ? "danger" : "primary"}`, type: "submit" }, confirmText);
    const cancelBtn = el("button", { class: "btn", type: "button" }, cancelText);

    // Remember the trigger so focus can be restored when the dialog closes.
    const previouslyFocused = document.activeElement;

    function close(value) {
      backdrop.remove();
      document.removeEventListener("keydown", onKey);
      if (previouslyFocused && typeof previouslyFocused.focus === "function") {
        previouslyFocused.focus();
      }
      resolve(value);
    }

    function focusableNodes() {
      return Array.from(
        backdrop.querySelectorAll(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((node) => node.offsetParent !== null);
    }

    function onKey(e) {
      if (e.key === "Escape") {
        close(false);
        return;
      }
      if (e.key === "Tab") {
        // Trap focus inside the dialog so Tab can't escape to the page behind it.
        const nodes = focusableNodes();
        if (!nodes.length) return;
        const first = nodes[0];
        const last = nodes[nodes.length - 1];
        const active = document.activeElement;
        if (e.shiftKey && (active === first || !backdrop.contains(active))) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && (active === last || !backdrop.contains(active))) {
          e.preventDefault();
          first.focus();
        }
      }
    }

    cancelBtn.addEventListener("click", () => close(false));
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) close(false);
    });

    const form = el(
      "form",
      {
        class: "modal-panel modal-sm",
        style: "min-width:340px;max-width:480px;",
        onsubmit: (e) => {
          e.preventDefault();
          close(true);
        },
      },
      el("h3", { class: "m-0" }, title),
      message ? el("p", { class: "muted m-0" }, message) : null,
      el(
        "div",
        { class: "row flex-end gap-8" },
        cancelBtn,
        confirmBtn,
      ),
    );

    backdrop.appendChild(form);
    document.body.appendChild(backdrop);
    document.addEventListener("keydown", onKey);
    cancelBtn.focus();
  });
}

/**
 * A small multi-field form dialog.
 *
 * @param {object} opts
 * @param {string} opts.title
 * @param {string} [opts.message]
 * @param {Array<{name: string, label: string, type?: string, value?: string,
 *   min?: string, max?: string, rows?: number, required?: boolean,
 *   minLength?: number, help?: string}>} opts.fields  type "textarea" for multi-line
 * @param {string} [opts.confirmText]
 * @param {(values: object) => string|null} [opts.validate]  message to show, or null
 * @returns {Promise<object|null>} field values by name, or null if cancelled
 */
export function formModal({ title, message = "", fields = [], confirmText = "Save", cancelText = "Cancel", validate, onSubmit } = {}) {
  return new Promise((resolve) => {
    const backdrop = el("div", { class: "modal-backdrop", role: "dialog", "aria-modal": "true", "aria-label": title });
    const errorEl = el("div", { class: "text-error modal-error", role: "alert" });
    const previouslyFocused = document.activeElement;

    const inputs = {};
    const rows = fields.map((f, i) => {
      const id = `form-modal-${f.name}-${i}`;
      const attrs = {
        id,
        class: "input w-full",
        name: f.name,
        value: f.value ?? "",
        required: f.required || undefined,
        minlength: f.minLength,
        min: f.min,
        max: f.max,
      };
      let input;
      if (f.type === "textarea") {
        input = el("textarea", { ...attrs, rows: f.rows || 3 });
      } else if (f.type === "select") {
        // options: [{ value, label }]; the matching one starts selected.
        input = el("select", { ...attrs, value: undefined },
          ...(f.options || []).map((o) => el("option", {
            value: String(o.value), selected: String(o.value) === String(f.value ?? "") || undefined,
          }, o.label ?? String(o.value))));
      } else if (f.type === "file") {
        input = el("input", { ...attrs, value: undefined, type: "file", accept: f.accept, class: "input w-full" });
      } else {
        input = el("input", { ...attrs, type: f.type || "text", placeholder: f.placeholder });
      }
      inputs[f.name] = input;
      return el("div", { class: "flex-col-4" },
        el("label", { for: id, text: f.label }),
        input,
        f.help ? el("div", { class: "muted", text: f.help }) : null,
      );
    });

    function close(value) {
      backdrop.remove();
      document.removeEventListener("keydown", onKey);
      if (previouslyFocused && typeof previouslyFocused.focus === "function") previouslyFocused.focus();
      resolve(value);
    }

    function onKey(e) {
      if (e.key === "Escape") { close(null); return; }
      if (e.key !== "Tab") return;
      const nodes = Array.from(backdrop.querySelectorAll("button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled])"));
      if (!nodes.length) return;
      const first = nodes[0];
      const last = nodes[nodes.length - 1];
      if (e.shiftKey && (document.activeElement === first || !backdrop.contains(document.activeElement))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !backdrop.contains(document.activeElement))) { e.preventDefault(); first.focus(); }
    }

    const cancelBtn = el("button", { class: "btn", type: "button", onClick: () => close(null) }, cancelText);
    const form = el("form", {
      class: "modal-panel modal-sm",
      style: "min-width:340px;max-width:520px;",
      // Let the browser enforce required/min/max/minlength first.
      onsubmit: (e) => {
        e.preventDefault();
        // File fields yield the File (or null), everything else its value.
        const values = Object.fromEntries(Object.entries(inputs).map(([k, n]) => [k, n.type === "file" ? (n.files?.[0] || null) : n.value]));
        const problem = validate ? validate(values) : null;
        if (problem) { errorEl.textContent = problem; return; }
        if (onSubmit) {
          // Keep the dialog open while the work runs; show its error inline.
          const submitBtn = form.querySelector("button[type=submit]");
          submitBtn.disabled = true;
          errorEl.textContent = "";
          Promise.resolve(onSubmit(values)).then((result) => close(result ?? values), (err) => {
            submitBtn.disabled = false;
            errorEl.textContent = err?.message || "Something went wrong.";
          });
          return;
        }
        close(values);
      },
    },
      el("h3", { class: "m-0" }, title),
      message ? el("p", { class: "muted m-0" }, message) : null,
      ...rows,
      errorEl,
      el("div", { class: "row flex-end gap-8" }, cancelBtn, el("button", { class: "btn primary", type: "submit" }, confirmText)),
    );

    backdrop.addEventListener("click", (e) => { if (e.target === backdrop) close(null); });
    backdrop.appendChild(form);
    document.body.appendChild(backdrop);
    document.addEventListener("keydown", onKey);
    inputs[fields[0]?.name]?.focus();
  });
}

/**
 * A dialog that only shows content (a one-time secret, a log) with a single
 * close button. `body` is a node or an array of nodes.
 */
export function infoModal({ title, body, closeText = "Close", wide = false } = {}) {
  return new Promise((resolve) => {
    const backdrop = el("div", { class: "modal-backdrop", role: "dialog", "aria-modal": "true", "aria-label": title });
    const previouslyFocused = document.activeElement;
    function close() {
      backdrop.remove();
      document.removeEventListener("keydown", onKey);
      if (previouslyFocused && typeof previouslyFocused.focus === "function") previouslyFocused.focus();
      resolve();
    }
    function onKey(e) {
      if (e.key === "Escape") close();
    }
    const closeBtn = el("button", { class: "btn primary", type: "button", onClick: close }, closeText);
    const panel = el("div", { class: `modal-panel ${wide ? "modal-lg" : "modal-sm"}` },
      el("h3", { class: "m-0" }, title),
      ...(Array.isArray(body) ? body : [body]).filter(Boolean),
      el("div", { class: "row flex-end gap-8" }, closeBtn),
    );
    backdrop.addEventListener("click", (e) => { if (e.target === backdrop) close(); });
    backdrop.appendChild(panel);
    document.body.appendChild(backdrop);
    document.addEventListener("keydown", onKey);
    closeBtn.focus();
  });
}
