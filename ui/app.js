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

function groupCard(g) {
  const dl = el("dl");
  dl.append(...row("Folder", g.folder ?? "-"), ...row("Provider", g.provider ?? "-"));
  const p = g.projected;
  if (p?.error) dl.append(...row("Projected sessions", `unavailable (${p.error})`));
  else if (p) {
    dl.append(...row("Projected sessions", p.enabled ? "on" : "off"));
    for (const [k, v] of Object.entries(p.settings ?? {})) dl.append(...row(k, String(v)));
  }
  const ul = el("ul");
  if (Array.isArray(g.shims)) for (const s of g.shims) ul.append(el("li", {}, s.shim_id ?? s.tool_name ?? "(unnamed)"));
  const shims = Array.isArray(g.shims) ? (g.shims.length ? ul : el("span", { class: "muted" }, "none")) : el("span", { class: "muted" }, "unavailable");
  return el("section", { class: "card" }, el("h2", {}, g.name ?? g.folder ?? g.id), el("div", { class: "muted" }, g.id), dl, el("h3", {}, "MCP shims"), shims);
}

async function appView(me) {
  $("who").textContent = `${me.user} @ ${me.instance || "this instance"}`;
  $("logout").hidden = false;
  const r = await api("/api/groups");
  if (!r.ok) { $("main").replaceChildren(el("p", { class: "error" }, r.status === 502 ? "NanoClaw is not answering." : "Could not load the groups.")); return; }
  $("main").replaceChildren(el("p", { class: "muted" }, "Read-only view. Changes arrive in later releases."), ...r.groups.map(groupCard));
}

async function start() {
  const me = await api("/api/session");
  if (me.authenticated) { csrf = me.csrf; await appView(me); } else loginView();
}

$("logout").addEventListener("click", async () => { await api("/api/logout", { method: "POST", body: {} }); csrf = ""; loginView(); });
start();
