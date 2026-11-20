// Everything is built with the DOM and textContent: nothing from NanoClaw or an agent is ever parsed as HTML.
const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) { if (k === "class") e.className = v; else if (k in e) e[k] = v; else e.setAttribute(k, v); }
  for (const kid of kids) e.append(kid);
  return e;
};
let csrf = "";

async function api(path, { method = "GET", body } = {}) {
  const r = await fetch(path, { method, headers: { ...(body ? { "content-type": "application/json" } : {}), ...(method !== "GET" ? { "x-csrf-token": csrf } : {}) }, body: body ? JSON.stringify(body) : undefined, credentials: "same-origin" });
  let j = {};
  try { j = await r.json(); } catch { /* not JSON */ }
  return { status: r.status, ok: r.ok, ...j };
}

function loginView(message = "") {
  const err = el("p", { class: "error", role: "alert" }, message);
  const pw = el("input", { type: "password", autocomplete: "current-password", required: true, id: "pw" });
  const code = el("input", { inputMode: "numeric", autocomplete: "one-time-code", pattern: "[0-9]{6}", maxLength: 6, required: true, id: "code" });
  const form = el("form", {}, el("label", {}, "Password", pw), el("label", {}, "Authenticator code", code), el("button", { type: "submit" }, "Log in"), err);
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const r = await api("/api/login", { method: "POST", body: { password: pw.value, code: code.value } });
    pw.value = ""; code.value = "";
    if (r.ok) { csrf = r.csrf; await start(); } else err.textContent = r.status === 429 ? "Too many attempts. Wait a little and try again." : "Login failed.";
  });
  $("main").replaceChildren(form);
  $("logout").hidden = true;
}

function row(dt, dd) { return [el("dt", {}, dt), el("dd", {}, dd)]; }

let editing = false;
function shimsBlock(g, choices, reload) {
  const granted = new Map((Array.isArray(g.shims) ? g.shims : []).map((s) => [s.shim_id, s]));
  const ids = [...new Set([...(choices.ids ?? []), ...granted.keys()])].sort();
  const msg = el("p", { class: "muted", role: "status" });
  const box = el("div", {});
  if (!ids.length) box.append(el("span", { class: "muted" }, choices.note ?? "No shims are available to this deployment."));
  for (const id of ids) {
    const on = granted.has(id), allowed = (choices.ids ?? []).includes(id);
    const cb = el("input", { type: "checkbox", checked: on, disabled: !editing || (!on && !allowed) });
    cb.addEventListener("change", async () => {
      cb.disabled = true;
      const r = await api("/api/shims", { method: "POST", body: { group: g.id, shim: id, grant: cb.checked } });
      msg.textContent = r.ok ? r.note : (r.error ?? "That did not work.");
      if (!r.ok) cb.checked = !cb.checked;
      cb.disabled = !editing;
      if (r.ok) await reload();
    });
    const state = on && granted.get(id).state && granted.get(id).state !== "active" ? ` (${granted.get(id).state})` : "";
    box.append(el("label", { class: "shim" }, cb, ` ${id}${state}${!on && !allowed ? " (not allowed here)" : ""}`));
  }
  const restart = el("button", { type: "button", disabled: !editing }, "Restart this agent's container");
  restart.addEventListener("click", async () => {
    if (!confirm("Restart this agent's running container? A reply in progress will be interrupted.")) return;
    const r = await api("/api/restart", { method: "POST", body: { group: g.id } });
    msg.textContent = r.ok ? `Restarted ${r.restarted} container(s).` : (r.error ?? "That did not work.");
  });
  return el("div", {}, box, el("div", {}, restart), msg);
}

function groupCard(g, choices, reload) {
  const dl = el("dl");
  dl.append(...row("Folder", g.folder ?? "-"), ...row("Provider", g.provider ?? "-"));
  const p = g.projected;
  if (p?.error) dl.append(...row("Projected sessions", `unavailable (${p.error})`));
  else if (p) {
    dl.append(...row("Projected sessions", p.enabled ? "on" : "off"));
    for (const [k, v] of Object.entries(p.settings ?? {})) dl.append(...row(k, String(v)));
  }
  const shims = Array.isArray(g.shims) ? shimsBlock(g, choices, reload) : el("span", { class: "muted" }, "unavailable");
  return el("section", { class: "card" }, el("h2", {}, g.name ?? g.folder ?? g.id), el("div", { class: "muted" }, g.id), dl, el("h3", {}, "MCP shims"), shims);
}

let tick = null;
// The mode bar: read-only by default; the button asks for a fresh authenticator code. The server is the real gate, this only shows state.
function modeBar(me, reload) {
  const bar = el("div", { class: "modebar" });
  const render = (edit) => {
    bar.replaceChildren();
    bar.classList.toggle("editing", edit.active);
    if (edit.active) {
      const leave = el("button", { type: "button" }, "Leave edit mode");
      leave.addEventListener("click", async () => { await api("/api/edit/leave", { method: "POST", body: {} }); await refresh(); });
      bar.append(el("strong", {}, "Edit mode"), el("span", {}, ` ${Math.ceil(edit.secondsLeft / 60)} min left. `), leave);
    } else {
      const open = el("button", { type: "button" }, "Edit mode");
      const code = el("input", { inputMode: "numeric", autocomplete: "one-time-code", pattern: "[0-9]{6}", maxLength: 6, id: "editcode", "aria-label": "Authenticator code" });
      const err = el("span", { class: "error", role: "alert" });
      const form = el("form", { hidden: true }, el("label", {}, "Authenticator code (a new one, not the one you logged in with) ", code), el("button", { type: "submit" }, "Start editing"), err);
      open.addEventListener("click", () => { form.hidden = !form.hidden; if (!form.hidden) code.focus(); });
      form.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const r = await api("/api/edit", { method: "POST", body: { code: code.value } });
        code.value = "";
        if (r.ok) await refresh(); else err.textContent = r.status === 429 ? " Too many attempts. Wait a little." : " Code not accepted. Wait for the next one.";
      });
      bar.append(el("span", {}, "Read-only. "), open, form);
    }
  };
  const refresh = async () => { const s = await api("/api/session"); if (!s.authenticated) { loginView(); return; } if (!!s.edit.active !== editing) { await reload(); return; } render(s.edit); };
  render(me.edit ?? { active: false, secondsLeft: 0 });
  clearInterval(tick); tick = setInterval(refresh, 30_000);
  return bar;
}

async function appView(me) {
  $("who").textContent = `${me.user} @ ${me.instance || "this instance"}`;
  $("logout").hidden = false;
  const r = await api("/api/groups");
  if (!r.ok) { $("main").replaceChildren(el("p", { class: "error" }, r.status === 502 ? "NanoClaw is not answering." : "Could not load the groups.")); return; }
  editing = !!me.edit?.active;
  const reload = async () => { await appView(await api("/api/session")); };
  $("main").replaceChildren(modeBar(me, reload), el("p", { class: "muted" }, "Shims can be changed in edit mode. Other settings arrive in later releases."), ...r.groups.map((g) => groupCard(g, r.shimChoices ?? {}, reload)));
}

async function start() {
  const me = await api("/api/session");
  if (me.authenticated) { csrf = me.csrf; await appView(me); } else loginView();
}

$("logout").addEventListener("click", async () => { await api("/api/logout", { method: "POST", body: {} }); csrf = ""; clearInterval(tick); loginView(); });
start();
