import { el } from "./el.js";

/** Copy text to the clipboard, with a fallback for non-secure contexts. */
export function copyText(text) {
  if (!text) return Promise.reject(new Error("Missing text"));
  if (navigator.clipboard?.writeText) {
    return navigator.clipboard.writeText(text);
  }
  const tmp = el("textarea", { style: "position:fixed; left:-9999px;" });
  tmp.value = text;
  document.body.appendChild(tmp);
  tmp.select();
  document.execCommand("copy");
  tmp.remove();
  return Promise.resolve();
}
