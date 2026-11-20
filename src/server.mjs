// The management page's HTTP server. No framework, no dependencies. Every response carries the security headers; every state change needs
// a session, an Origin that matches the Host, and the CSRF token; every NanoClaw call goes through the allowlist in ncl.mjs.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { verifyPassword } from "./auth/password.mjs";
import { verifyTotp } from "./auth/totp.mjs";
import { loadCredentials, saveCredentials } from "./credentials.mjs";
import { NclError, isShimId } from "./ncl.mjs";
import { tail } from "./audit.mjs";

const HERE = path.dirname(new URL(import.meta.url).pathname);
const STATIC = { "/": ["index.html", "text/html; charset=utf-8"], "/app.js": ["app.js", "text/javascript; charset=utf-8"], "/style.css": ["style.css", "text/css; charset=utf-8"] };
const MAX_BODY = 16 * 1024;

const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const HEADERS = {
  "content-security-policy": CSP,
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
};

const pick = (o, keys) => Object.fromEntries(keys.filter((k) => o && Object.hasOwn(o, k) && ["string", "number", "boolean"].includes(typeof o[k])).map((k) => [k, o[k]]));

export function createServer({ config, ncl, sessions, guard, audit, now = Date.now }) {
  const insecure = config.insecureCookies === true;
  const cookieName = insecure ? "hive_session" : "__Host-hive_session";
  const editMs = Math.min(Math.max(Number(config.editMinutes ?? 10), 1), 30) * 60_000;      // how long edit mode lasts; never more than 30 minutes
  const allowedHosts = new Set(config.allowedHosts.map((h) => h.toLowerCase()));
  const ui = Object.fromEntries(Object.entries(STATIC).map(([u, [f, t]]) => [u, { body: fs.readFileSync(path.join(config.uiDir ?? path.join(HERE, "../ui"), f)), type: t }]));

  const send = (res, status, body, extra = {}) => {
    if (status === 413) extra = { ...extra, connection: "close" };
    const isJson = typeof body !== "string" && !Buffer.isBuffer(body);
    res.writeHead(status, { ...HEADERS, "content-type": isJson ? "application/json; charset=utf-8" : "text/plain; charset=utf-8", ...extra });
    res.end(isJson ? JSON.stringify(body) : body);
  };
  const parseCookies = (h) => Object.fromEntries(String(h ?? "").split(";").map((p) => p.trim().split(/=(.*)/s).slice(0, 2)).filter(([k, v]) => k && v !== undefined));
  const setCookie = (id, maxAge) => `${cookieName}=${id}; Path=/; HttpOnly; SameSite=Strict${insecure ? "" : "; Secure"}; Max-Age=${maxAge}`;
  const readJson = (req) => new Promise((resolve, reject) => {
    let n = 0, refused = false; const chunks = [];
    req.on("data", (c) => { n += c.length; if (n > MAX_BODY) { if (!refused) { refused = true; chunks.length = 0; reject(Object.assign(new Error("too large"), { status: 413 })); } } else if (!refused) chunks.push(c); });
    req.on("end", () => { if (refused) return; try { const j = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"); resolve(j && typeof j === "object" && !Array.isArray(j) ? j : {}); } catch { reject(Object.assign(new Error("bad json"), { status: 400 })); } });
    req.on("error", reject);
  });

  // What the page may offer: the pool, limited by the deployment's ceiling (NanoClaw enforces the same on every grant).
  async function shimChoices() {
    try {
      const p = await ncl.call("shim-pool");
      const pool = Array.isArray(p?.shims) ? p.shims.filter((x) => typeof x === "string") : [];
      if (p?.ceiling_error) return { ids: [], note: "The operator's shim ceiling could not be read." };
      if (!Array.isArray(p?.ceiling)) return { ids: [], note: "No shim ceiling is declared for this deployment, so no shim can be switched on from here. The operator declares one." };
      const ceil = new Set(p.ceiling);
      return { ids: pool.filter((x) => isShimId(x) && ceil.has(x)).sort() };
    } catch (e) { return { ids: [], note: "The shim pool is unavailable." }; }
  }

  async function groupsView() {
    const groups = await ncl.call("groups-list");
    const out = [];
    for (const g of Array.isArray(groups) ? groups.slice(0, 50) : []) {
      const row = pick(g, ["id", "name", "folder", "provider", "created_at"]);
      if (!row.id) continue;
      const settle = async (p) => { try { return await p; } catch (e) { return { error: e instanceof NclError ? e.code : "error" }; } };
      const [proj, shims] = await Promise.all([settle(ncl.call("projected-show", { group: row.id })), settle(ncl.call("shim-list", { group: row.id }))]);
      row.projected = proj?.error ? proj : { enabled: !!proj?.enabled, settings: pick(proj?.settings ?? {}, ["n", "cueTurns", "keep", "retention", "ttlMs", "briefDeadlineMs"]) };
      row.shims = Array.isArray(shims) ? shims.slice(0, 100).map((s) => pick(s, ["shim_id", "tool_name", "state"])) : shims;       // never env_keys or env
      out.push(row);
    }
    return out;
  }

  return http.createServer(async (req, res) => {
    try {
      const host = String(req.headers.host ?? "").toLowerCase();
      if (!allowedHosts.has(host)) return send(res, 421, "unknown host");        // DNS rebinding: only names we were told to answer to
      const url = new URL(req.url, `http://${host}`);
      const isGet = req.method === "GET" || req.method === "HEAD";

      if (isGet && Object.hasOwn(ui, url.pathname)) { const f = ui[url.pathname]; res.writeHead(200, { ...HEADERS, "content-type": f.type }); return res.end(req.method === "HEAD" ? undefined : f.body); }

      const sid = parseCookies(req.headers.cookie)[cookieName];
      const sess = sessions.get(sid);

      if (!isGet) {
        const origin = req.headers.origin;
        const ok = origin ? new URL(origin).host.toLowerCase() === host : false;  // a browser always sends Origin on a POST; none means not a browser form
        if (!ok) return send(res, 403, { error: "forbidden" });
        if (!String(req.headers["content-type"] ?? "").startsWith("application/json")) return send(res, 415, { error: "json only" });
      }

      if (url.pathname === "/api/session" && isGet) return send(res, 200, { authenticated: !!sess, csrf: sess?.csrf, user: sess?.user, instance: config.instanceName ?? "", edit: { active: (sess?.editLeftMs ?? 0) > 0, secondsLeft: Math.ceil((sess?.editLeftMs ?? 0) / 1000) } });

      if (url.pathname === "/api/login" && req.method === "POST") {
        const wait = guard.wait();
        if (wait > 0) return send(res, 429, { error: "Too many attempts. Wait and try again." }, { "retry-after": String(Math.ceil(wait / 1000)) });
        const body = await readJson(req);
        const cred = loadCredentials(config.credentialsFile);
        const pwOk = verifyPassword(body.password, cred.passwordHash);               // both factors are always checked, so the answer never says which failed
        const t = verifyTotp(cred.totpSecret, String(body.code ?? ""), { now: now(), lastStep: cred.lastTotpStep });
        if (!(pwOk && t.ok)) { guard.fail(); audit.record("login.fail"); return send(res, 401, { error: "Login failed." }); }
        guard.succeed();
        saveCredentials(config.credentialsFile, { ...cred, lastTotpStep: t.step });
        const s = sessions.create(cred.user);
        audit.record("login.ok", { user: cred.user });
        return send(res, 200, { ok: true, csrf: s.csrf }, { "set-cookie": setCookie(s.id, Math.floor(sessions.absoluteMs / 1000)) });
      }

      if (!sess) return send(res, 401, { error: "Not logged in." });
      if (!isGet && !sessions.csrfOk(sid, req.headers["x-csrf-token"])) return send(res, 403, { error: "forbidden" });

      if (url.pathname === "/api/logout" && req.method === "POST") {
        sessions.destroy(sid); audit.record("logout", { user: sess.user });
        return send(res, 200, { ok: true }, { "set-cookie": setCookie("", 0) });
      }
      // Edit mode. Read-only is the default. Entering it needs a fresh authenticator code (a step newer than the one that logged in, so a
      // shoulder-surfed or logged code is useless), lasts editMinutes, and ends on request, on expiry or on logout.
      if (url.pathname === "/api/edit" && req.method === "POST") {
        const wait = guard.wait();
        if (wait > 0) return send(res, 429, { error: "Too many attempts. Wait and try again." }, { "retry-after": String(Math.ceil(wait / 1000)) });
        const body = await readJson(req);
        const cred = loadCredentials(config.credentialsFile);
        const t = verifyTotp(cred.totpSecret, String(body.code ?? ""), { now: now(), lastStep: cred.lastTotpStep });
        if (!t.ok) { guard.fail(); audit.record("edit.fail", { user: sess.user }); return send(res, 401, { error: "That code was not accepted. Wait for the next one." }); }
        guard.succeed();
        saveCredentials(config.credentialsFile, { ...cred, lastTotpStep: t.step });
        sessions.markStepUp(sid); sessions.enterEdit(sid, editMs);
        audit.record("edit.enter", { user: sess.user, minutes: editMs / 60_000 });
        return send(res, 200, { ok: true, secondsLeft: Math.floor(editMs / 1000) });
      }
      if (url.pathname === "/api/edit/leave" && req.method === "POST") { sessions.leaveEdit(sid); audit.record("edit.leave", { user: sess.user }); return send(res, 200, { ok: true }); }
      // The rule that makes the mode real: any other request that changes something is refused unless edit mode is on (checked here, on the
      // server, for every present and future change endpoint).
      if (!isGet && url.pathname !== "/api/logout" && !sessions.editActive(sid)) { audit.record("edit.refused", { user: sess.user, path: url.pathname }); return send(res, 403, { error: "Edit mode is off." }); }

      if (url.pathname === "/api/groups" && isGet) return send(res, 200, { groups: await groupsView(), shimChoices: await shimChoices() });

      // Changes (reached only in edit mode: the gate above). Every id is checked against what NanoClaw reports, not just its shape.
      if (url.pathname === "/api/shims" && req.method === "POST") {
        const b = await readJson(req);
        if (typeof b.group !== "string" || !isShimId(b.shim) || typeof b.grant !== "boolean") return send(res, 400, { error: "group, shim and grant are needed" });
        const groups = await ncl.call("groups-list");
        if (!Array.isArray(groups) || !groups.some((g) => g?.id === b.group)) return send(res, 404, { error: "no such group" });
        if (b.grant) {
          if (!(await shimChoices()).ids.includes(b.shim)) return send(res, 403, { error: "That shim is not allowed here." });
          await ncl.call("shim-grant", { group: b.group, shim: b.shim });
        } else {
          await ncl.call("shim-revoke", { group: b.group, shim: b.shim });
        }
        audit.record(b.grant ? "shim.grant" : "shim.revoke", { user: sess.user, group: b.group, shim: b.shim });
        return send(res, 200, { ok: true, note: b.grant ? "Calls work at once; the agent's tool list updates when its container restarts." : "Calls stop at once." });
      }
      if (url.pathname === "/api/restart" && req.method === "POST") {
        const b = await readJson(req);
        if (typeof b.group !== "string") return send(res, 400, { error: "group is needed" });
        const groups = await ncl.call("groups-list");
        if (!Array.isArray(groups) || !groups.some((g) => g?.id === b.group)) return send(res, 404, { error: "no such group" });
        const r = await ncl.call("groups-restart", { id: b.group });
        audit.record("group.restart", { user: sess.user, group: b.group });
        return send(res, 200, { ok: true, restarted: Number(r?.restarted ?? 0) });
      }
      if (url.pathname === "/api/audit" && isGet) return send(res, 200, { events: tail(config.auditFile, 50).map((e) => pick(e, ["seq", "ts", "event", "user", "group"])) });
      return send(res, 404, { error: "not found" });
    } catch (e) {
      if (e?.status) return send(res, e.status, { error: e.message });
      if (e instanceof NclError) return send(res, 502, { error: "NanoClaw is not answering.", code: e.code });
      process.stderr.write(JSON.stringify({ t: new Date().toISOString(), error: e?.code ?? e?.name ?? "error" }) + "\n");   // never the message: it could hold a secret
      return send(res, 500, { error: "internal error" });
    }
  });
}
