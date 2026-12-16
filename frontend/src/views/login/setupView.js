import { el } from "../../ui/dom/el.js";
import { toast } from "../../ui/components/toast.js";
import { me, setupFirstAdmin, setupStatus } from "../../api/auth.js";
import { setSession } from "../../state/store.js";
import { navigate } from "../../router/router.js";
import { takeReturnPath } from "../../router/location.js";

/**
 * First-run setup (v4.18.0): create the first Admin on a fresh install.
 * The server only accepts it with the setup code from its own log, and only
 * while no active Admin exists, so this page sends everyone else to login.
 */
export async function SetupView() {
  let needed;
  try {
    needed = Boolean((await setupStatus())?.needed);
  } catch {
    needed = false;
  }
  if (!needed) {
    navigate("/login");
    return null;
  }

  const input = (id, attrs) => el("input", { class: "input", id, required: true, ...attrs });
  const codeInput = input("setup-code", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: "XXXX-XXXX-XXXX-XXXX" });
  const usernameInput = input("setup-username", { type: "text", autocomplete: "username", value: "admin" });
  const emailInput = input("setup-email", { type: "email", autocomplete: "email" });
  const passwordInput = input("setup-password", { type: "password", autocomplete: "new-password", minlength: "12" });
  const confirmInput = input("setup-confirm", { type: "password", autocomplete: "new-password", minlength: "12" });
  const btn = el("button", { class: "btn primary", type: "submit" }, "Create Admin");

  const field = (label, control, hint) =>
    el("label", { class: "flex-col", style: "gap:4px" },
      el("span", { class: "muted" }, label),
      control,
      hint ? el("span", { class: "muted text-sm" }, hint) : null,
    );

  async function handleSubmit(event) {
    event.preventDefault();
    const body = {
      setupCode: codeInput.value.trim(),
      username: usernameInput.value.trim(),
      email: emailInput.value.trim(),
      password: passwordInput.value,
    };
    if (!body.setupCode || !body.username || !body.email || !body.password) {
      toast({ title: "Missing fields", message: "Fill in every field." });
      return;
    }
    if (body.password !== confirmInput.value) {
      toast({ title: "Mismatch", message: "The passwords do not match." });
      confirmInput.focus();
      return;
    }

    btn.disabled = true;
    btn.textContent = "Creating…";
    try {
      const res = await setupFirstAdmin(body);
      setSession({ token: res.token, refreshToken: res.refresh_token || null, user: res.user });
      try {
        const fresh = await me();
        setSession({
          token: res.token,
          refreshToken: res.refresh_token || null,
          user: fresh,
          teams: fresh?.teams || [],
          currentTeamId: fresh?.current_team_id ?? null,
        });
      } catch {
        // the session from the setup response is enough to carry on
      }
      toast({ title: "Setup complete", message: `Signed in as ${res.user?.username || body.username}, an Admin.` });
      navigate(takeReturnPath(null));
    } catch (e) {
      const errorField = e?.payload?.field;
      // 409 with no field: someone finished setup meanwhile; sign in instead.
      if (e?.status === 409 && !errorField) {
        toast({ title: "Already set up", message: e?.message || "Sign in instead." });
        navigate("/login");
        return;
      }
      toast({ title: "Setup failed", message: e?.message || "Unknown error" });
      const target = { setup_code: codeInput, username: usernameInput, email: emailInput, password: passwordInput }[errorField];
      if (target) target.focus();
    } finally {
      btn.disabled = false;
      btn.textContent = "Create Admin";
    }
  }

  const form = el(
    "form",
    { class: "form-grid" },
    field("Setup code", codeInput),
    field("Username", usernameInput),
    field("Email", emailInput),
    field("Password", passwordInput, "At least 12 characters."),
    field("Confirm password", confirmInput),
    el("div", { class: "form-actions" }, btn),
  );
  form.addEventListener("submit", handleSubmit);

  return el("div", { class: "card", style: "max-width: 480px; margin: 40px auto;" },
    el("h1", { class: "page-title", text: "Set up UVT" }),
    el("p", { class: "muted", text: "No Admin account exists yet. Create the first one; it can then invite everyone else." }),
    el("p", { class: "muted" },
      "The setup code is in the backend's log, or run ",
      el("code", { style: "white-space: nowrap", text: "flask setup-code" }),
      " in the backend container (for example ",
      el("code", { text: "docker compose exec backend flask setup-code" }),
      ").",
    ),
    form,
  );
}
