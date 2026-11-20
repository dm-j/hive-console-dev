import { test, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createServer } from "../src/server.mjs";
import { createNcl } from "../src/ncl.mjs";
import { SessionStore } from "../src/auth/session.mjs";
import { LoginGuard } from "../src/auth/guard.mjs";
import { Audit, verifyAudit } from "../src/audit.mjs";
import { createCredentials, loadCredentials } from "../src/credentials.mjs";
import { hotp } from "../src/auth/totp.mjs";
import { validateConfig } from "../src/main.mjs";

const NOW = 1_700_000_000_000;
const PW = "a long and sensible passphrase";
const HOST = "console.test";

const worlds = [];
after(() => { for (const c of worlds) c(); });

async function world(opts = {}) {
  const { config: cfgOver = {}, ...rest } = opts;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "con-"));
  const credentialsFile = path.join(dir, "cred.json"), auditFile = path.join(dir, "audit.log"), socketPath = path.join(dir, "ncl.sock");
  const secret = createCredentials(credentialsFile, { user: "david", password: PW });
  const calls = [], frames = [], poolCeiling = { value: ["srv/tool", "srv/other"] };
  const host = net.createServer((c) => {
    let b = "";
    c.on("data", (d) => {
      b += d; const i = b.indexOf("\n"); if (i < 0) return;
      const f = JSON.parse(b.slice(0, i)); calls.push(f.command); frames.push(f);
      const data = f.command === "groups-list" ? [{ id: "g1", name: "<img src=x onerror=alert(1)>", folder: "lumen", provider: "pi", secret_token: "NOPE" }]
        : f.command === "projected-show" ? { enabled: true, settings: { n: 12, cueTurns: 5, evil: "x" } }
        : f.command === "shim-list" ? [{ shim_id: "srv/tool", tool_name: "srv_tool", state: "active", env_keys: ["KEY"], env: { KEY: "secret" } }]
        : f.command === "shim-pool" ? { shims: ["srv/tool", "srv/other", "x/denied"], ceiling: poolCeiling.value, problems: [] }
        : f.command === "groups-restart" ? { restarted: 1 }
        : f.command.startsWith("shim-") ? { ok: true } : [];
      c.write(JSON.stringify({ id: f.id, ok: true, data }) + "\n");
    });
  });
  await new Promise((r) => host.listen(socketPath, r));
  const config = { allowedHosts: [HOST], socketPath, credentialsFile, auditFile, insecureCookies: true, instanceName: "nanotest", uiDir: path.resolve("ui"), ...cfgOver };
  const guard = new LoginGuard();
  const sessions = new SessionStore();
  const srv = createServer({ config, ncl: createNcl({ socketPath }), sessions, guard, audit: new Audit(auditFile), now: () => NOW, ...rest });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const req = (method, url, { body, headers = {}, raw } = {}) => new Promise((resolve, reject) => {
    const data = raw ?? (body === undefined ? undefined : JSON.stringify(body));
    const r = http.request({ host: "127.0.0.1", port, method, path: url, agent: false, headers: { host: HOST, ...(data !== undefined ? { "content-type": "application/json", "content-length": Buffer.byteLength(data) } : {}), ...headers } }, (res) => {
      let t = ""; res.on("data", (c) => (t += c)); res.on("end", () => { let j; try { j = JSON.parse(t); } catch { j = t; } resolve({ status: res.statusCode, headers: res.headers, body: j }); });
    });
    r.on("error", reject); if (data !== undefined) r.write(data); r.end();
  });
  const origin = { origin: `http://${HOST}` };
  const code = () => hotp(loadCredentials(credentialsFile).totpSecret, Math.floor(NOW / 30000));
  const login = async () => {
    const r = await req("POST", "/api/login", { body: { password: PW, code: code() }, headers: origin });
    return { r, cookie: (r.headers["set-cookie"] ?? [""])[0].split(";")[0], csrf: r.body.csrf };
  };
  worlds.push(() => { srv.closeAllConnections?.(); srv.close(); host.close(); });
  return { req, origin, login, code, calls, frames, poolCeiling, config, guard, sessions, secret, auditFile, credentialsFile, close: () => { srv.closeAllConnections?.(); srv.close(); host.close(); } };
}

test("every response carries the security headers; static files are served; unknown hosts are refused", async () => {
  const w = await world();
  const r = await w.req("GET", "/");
  assert.equal(r.status, 200);
  assert.match(r.headers["content-security-policy"], /default-src 'none'.*script-src 'self'.*frame-ancestors 'none'/);
  for (const h of ["x-content-type-options", "x-frame-options", "referrer-policy", "cache-control"]) assert.ok(r.headers[h], h);
  assert.equal(r.headers["cache-control"], "no-store");
  assert.equal((await w.req("GET", "/app.js")).status, 200);
  assert.equal((await w.req("GET", "/", { headers: { host: "evil.example" } })).status, 421);
  assert.equal((await w.req("GET", "/api/session")).body.authenticated, false);
  assert.equal((await w.req("GET", "/nope")).status, 401);                       // not even the existence of a route is shown to an anonymous caller
  assert.equal((await w.req("GET", "/api/groups")).status, 401);
  w.close();
});

test("login: needs the password AND the current code; a wrong answer never says which; a code works once", async () => {
  const w = await world();
  const bad = [{ password: "wrong password here", code: w.code() }, { password: PW, code: "000000" }, { password: PW }, { code: w.code() }];
  const msgs = new Set();
  for (const body of bad) { const r = await w.req("POST", "/api/login", { body, headers: w.origin }); assert.equal(r.status, 401); msgs.add(JSON.stringify(r.body)); }
  assert.equal(msgs.size, 1);
  const ok = await w.login();
  assert.equal(ok.r.status, 200);
  assert.match(ok.r.headers["set-cookie"][0], /HttpOnly; SameSite=Strict/);
  const again = await w.req("POST", "/api/login", { body: { password: PW, code: w.code() }, headers: w.origin });
  assert.equal(again.status, 401);                                               // the same code cannot be used again
  assert.equal(verifyAudit(w.auditFile).ok, true);
  w.close();
});

test("a secure deployment uses a __Host- cookie with Secure", async () => {
  const w2 = await world({ config: { insecureCookies: false } });
  const r = await w2.req("POST", "/api/login", { body: { password: PW, code: w2.code() }, headers: w2.origin });
  assert.match(r.headers["set-cookie"][0], /^__Host-hive_session=.*; Path=\/; HttpOnly; SameSite=Strict; Secure/);
  w2.close();
});

test("throttle: after five failures further attempts are refused with Retry-After, even with the right answer", async () => {
  const w = await world();
  for (let i = 0; i < 6; i++) await w.req("POST", "/api/login", { body: { password: "nope nope nope", code: "000000" }, headers: w.origin });
  const r = await w.req("POST", "/api/login", { body: { password: PW, code: w.code() }, headers: w.origin });
  assert.equal(r.status, 429);
  assert.ok(Number(r.headers["retry-after"]) > 0);
  w.close();
});

test("state changes need an Origin that matches the Host, JSON, and the CSRF token", async () => {
  const w = await world();
  const { cookie, csrf } = await w.login();
  const post = (headers, body = {}) => w.req("POST", "/api/logout", { body, headers: { cookie, ...headers } });
  assert.equal((await post({})).status, 403);                                                    // no Origin
  assert.equal((await post({ origin: "http://evil.example", "x-csrf-token": csrf })).status, 403);
  assert.equal((await post({ ...w.origin })).status, 403);                                       // no token
  assert.equal((await post({ ...w.origin, "x-csrf-token": "wrong" })).status, 403);
  assert.equal((await w.req("POST", "/api/logout", { raw: "x=1", headers: { cookie, ...w.origin, "content-type": "application/x-www-form-urlencoded", "x-csrf-token": csrf } })).status, 415);
  assert.equal((await post({ ...w.origin, "x-csrf-token": csrf })).status, 200);
  assert.equal((await w.req("GET", "/api/groups", { headers: { cookie } })).status, 401);        // logged out: the session is gone on the server
  w.close();
});

test("the groups view shows only whitelisted fields, and nothing from NanoClaw is trusted as markup", async () => {
  const w = await world();
  const { cookie } = await w.login();
  const r = await w.req("GET", "/api/groups", { headers: { cookie } });
  assert.equal(r.status, 200);
  const g = r.body.groups[0];
  assert.deepEqual(Object.keys(g).sort(), ["folder", "id", "name", "projected", "provider", "shims"]);
  assert.deepEqual(g.projected, { enabled: true, settings: { n: 12, cueTurns: 5 } });          // "evil" dropped
  assert.deepEqual(g.shims, [{ shim_id: "srv/tool", tool_name: "srv_tool", state: "active" }]);                 // the shim's env is never sent
  assert.equal(JSON.stringify(r.body).includes("NOPE") || JSON.stringify(r.body).includes("secret"), false);
  assert.deepEqual([...new Set(w.calls)].sort(), ["groups-list", "projected-show", "shim-list", "shim-pool"]);
  assert.ok(!fs.readFileSync(path.resolve("ui/app.js"), "utf8").match(/innerHTML|insertAdjacentHTML|outerHTML|document\.write|eval\(/));
  w.close();
});

test("oversized and malformed bodies are refused; an unreachable NanoClaw is a 502, not a crash", async () => {
  const w = await world();
  assert.equal((await w.req("POST", "/api/login", { raw: "x".repeat(20000), headers: w.origin })).status, 413);
  assert.equal((await w.req("POST", "/api/login", { raw: "{not json", headers: w.origin })).status, 400);
  const { cookie } = await w.login();
  w.close();
  const dead = await world({ ncl: createNcl({ socketPath: "/nonexistent/ncl.sock" }) });
  const l = await dead.login();
  const r = await dead.req("GET", "/api/groups", { headers: { cookie: l.cookie } });
  assert.equal(r.status, 502);
  dead.close();
});

test("config: refuses a non-loopback bind unless explicitly allowed, and needs allowedHosts", () => {
  const base = { socketPath: "/s", credentialsFile: "/c", auditFile: "/a", allowedHosts: ["localhost:8480"] };
  assert.equal(validateConfig(base).bind, "127.0.0.1");
  assert.throws(() => validateConfig({ ...base, bind: "0.0.0.0" }), /not loopback/);
  assert.equal(validateConfig({ ...base, bind: "0.0.0.0", allowPublicBind: true }).bind, "0.0.0.0");
  assert.throws(() => validateConfig({ ...base, allowedHosts: [] }), /allowedHosts/);
  assert.throws(() => validateConfig({ ...base, socketPath: "rel" }), /absolute/);
});

test("credentials: a group- or world-readable file is refused", () => {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "cr-")), "c.json");
  createCredentials(f, { user: "u", password: PW });
  assert.ok(loadCredentials(f));
  fs.chmodSync(f, 0o644);
  assert.throws(() => loadCredentials(f), /chmod 600/);
});

test("edit mode: off by default; changes refused on the server; a fresh code turns it on, for a limited time; replay and logout end it", async () => {
  const w = await world();
  const { cookie, csrf } = await w.login();
  const h = { ...w.origin, cookie, "x-csrf-token": csrf };
  const s0 = await w.req("GET", "/api/session", { headers: { cookie } });
  assert.equal(s0.body.edit.active, false);
  const refused = await w.req("POST", "/api/anything", { body: {}, headers: h });                 // any change endpoint, present or future
  assert.equal(refused.status, 403); assert.match(refused.body.error, /Edit mode is off/);
  const same = await w.req("POST", "/api/edit", { body: { code: w.code() }, headers: h });          // the code that logged in is spent
  assert.equal(same.status, 401);
  const wrong = await w.req("POST", "/api/edit", { body: { code: "000000" }, headers: h });
  assert.equal(wrong.status, 401);
  assert.equal((await w.req("POST", "/api/edit", { body: {}, headers: { ...w.origin, cookie } })).status, 403);   // no CSRF token
  const verifyAhead = hotp(loadCredentials(w.credentialsFile).totpSecret, Math.floor(NOW / 30000) + 1);   // the next step's code (within the window)
  const on = await w.req("POST", "/api/edit", { body: { code: verifyAhead }, headers: h });
  assert.equal(on.status, 200);
  assert.ok(on.body.secondsLeft > 0 && on.body.secondsLeft <= 1800);
  assert.equal((await w.req("GET", "/api/session", { headers: { cookie } })).body.edit.active, true);
  assert.equal((await w.req("POST", "/api/anything", { body: {}, headers: h })).status, 404);      // now it reaches routing (no such endpoint)
  const replay = await w.req("POST", "/api/edit", { body: { code: verifyAhead }, headers: h });
  assert.equal(replay.status, 401);
  assert.equal((await w.req("POST", "/api/edit/leave", { body: {}, headers: h })).status, 200);
  assert.equal((await w.req("POST", "/api/anything", { body: {}, headers: h })).status, 403);
  assert.equal(verifyAudit(w.auditFile).ok, true);
});

async function editing(w, session) {
  const { cookie, csrf } = session ?? await w.login();
  const h = { ...w.origin, cookie, "x-csrf-token": csrf };
  const next = hotp(loadCredentials(w.credentialsFile).totpSecret, Math.floor(NOW / 30000) + 1);
  assert.equal((await w.req("POST", "/api/edit", { body: { code: next }, headers: h })).status, 200);
  return { cookie, h };
}

test("shims: choices are the pool within the ceiling; changes only in edit mode; only checked ids reach NanoClaw; never env", async () => {
  const w = await world();
  const { cookie, csrf } = await w.login();
  const ro = { ...w.origin, cookie, "x-csrf-token": csrf };
  const view = await w.req("GET", "/api/groups", { headers: { cookie } });
  assert.deepEqual(view.body.shimChoices.ids, ["srv/other", "srv/tool"]);                    // x/denied is in the pool but over the ceiling
  assert.ok(!JSON.stringify(view.body).includes("secret") && !JSON.stringify(view.body).includes("env_keys"));
  assert.equal(view.body.groups[0].shims[0].state, "active");
  assert.equal((await w.req("POST", "/api/shims", { body: { group: "g1", shim: "srv/other", grant: true }, headers: ro })).status, 403);   // read-only
  w.poolCeiling.value = null;                                                                  // no ceiling declared: fail closed, offer nothing
  const none = await w.req("GET", "/api/groups", { headers: { cookie } });
  assert.deepEqual(none.body.shimChoices.ids, []); assert.match(none.body.shimChoices.note, /ceiling/);
  w.poolCeiling.value = ["srv/tool", "srv/other"];
  assert.ok(!w.calls.includes("shim-grant"));

  const e = await editing(w, { cookie, csrf });
  const post = (body) => w.req("POST", "/api/shims", { body, headers: e.h });
  assert.equal((await post({ group: "g1", shim: "srv/other", grant: true })).status, 200);
  assert.deepEqual(w.frames.find((f) => f.command === "shim-grant").args, { group: "g1", shim: "srv/other" });   // exactly these two, no env
  assert.equal((await post({ group: "g1", shim: "x/denied", grant: true })).status, 403);                        // over the ceiling: refused before NanoClaw
  assert.equal(w.frames.filter((f) => f.command === "shim-grant").length, 1);
  assert.equal((await post({ group: "nope", shim: "srv/other", grant: true })).status, 404);
  assert.equal((await post({ group: "g1", shim: "../etc", grant: true })).status, 400);
  assert.equal((await post({ group: "g1", shim: "srv/other", grant: "yes" })).status, 400);
  assert.equal((await post({ group: "g1", shim: "srv/other", grant: true, env: { A: "b" } })).status, 200);        // extra fields are ignored, never forwarded
  assert.ok(w.frames.filter((f) => f.command === "shim-grant").every((f) => !("env" in f.args)));
  assert.equal((await post({ group: "g1", shim: "srv/tool", grant: false })).status, 200);
  assert.ok(w.frames.some((f) => f.command === "shim-revoke" && f.args.shim === "srv/tool"));
  const r = await w.req("POST", "/api/restart", { body: { group: "g1" }, headers: e.h });
  assert.equal(r.status, 200); assert.equal(r.body.restarted, 1);
  assert.equal((await w.req("POST", "/api/restart", { body: { group: "nope" }, headers: e.h })).status, 404);
  const log = fs.readFileSync(w.auditFile, "utf8");
  assert.match(log, /shim\.grant/); assert.match(log, /shim\.revoke/); assert.match(log, /group\.restart/); assert.doesNotMatch(log, /secret/);
  assert.equal(verifyAudit(w.auditFile).ok, true);
});
