export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);

  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else if (v === false || v === null || v === undefined) continue;
    // A <textarea>'s value lives in its text content; setAttribute("value")
    // is ignored. Every edit form built with el("textarea", { value }) opened
    // empty, and saving then wiped the stored description/notes.
    else if (k === "value" && String(tag).toLowerCase() === "textarea") node.textContent = String(v);
    else node.setAttribute(k, String(v));
  }

  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }

  return node;
}

/** replaceChildren that skips null/false/undefined (the native one turns
 * them into "null"/"false" text nodes, so conditional sections leaked). */
export function setChildren(node, ...children) {
  node.replaceChildren(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

let _fieldSeq = 0;
/**
 * A real <label> for a control (v4.11.0): clicking it focuses the control and
 * screen readers announce the caption. Gives the control an id if it has none.
 */
export function fieldLabel(text, control, { className = "muted field-caption" } = {}) {
  if (!control.id) control.id = `uvt-field-${++_fieldSeq}`;
  return el("label", { class: className, for: control.id, text });
}
