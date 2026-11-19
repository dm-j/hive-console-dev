import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { hashPassword, verifyPassword, checkPolicy } from "../src/auth/password.mjs";
import { base32Encode, base32Decode, hotp, verifyTotp, newSecret, otpauthUri } from "../src/auth/totp.mjs";
import { SessionStore } from "../src/auth/session.mjs";
import { LoginGuard } from "../src/auth/guard.mjs";
import { Audit, verifyAudit, tail } from "../src/audit.mjs";

test("password: hash and verify, salted, policy, malformed records", () => {
  const h = hashPassword("correct horse battery");
  assert.ok(verifyPassword("correct horse battery", h));
  assert.ok(!verifyPassword("correct horse batterx", h));
  assert.ok(!verifyPassword("", h));
  assert.notEqual(hashPassword("correct horse battery"), h);                  // fresh salt each time
  for (const bad of [undefined, null, "", "scrypt$1$2", "md5$a$b$c$d$e", "scrypt$99$8$1$AAAA$AAAA"]) assert.equal(verifyPassword("x".repeat(12), bad), false);
  assert.match(checkPolicy("short"), /at least 12/);
  assert.match(checkPolicy("aaaaaaaaaaaaaaa"), /repeated/);
  assert.equal(checkPolicy("a perfectly fine passphrase"), null);
  assert.throws(() => hashPassword("short"));
});

test("totp: the RFC 6238 vectors (SHA-1, six digits)", () => {
  const secret = base32Encode(Buffer.from("12345678901234567890"));
  for (const [t, code] of [[59, "287082"], [1111111109, "081804"], [1111111111, "050471"], [1234567890, "005924"], [2000000000, "279037"], [20000000000, "353130"]]) {
    assert.equal(hotp(secret, Math.floor(t / 30)), code, `t=${t}`);
  }
  assert.deepEqual(base32Decode(base32Encode(Buffer.from("hello world"))), Buffer.from("hello world"));
});
test("totp: window, wrong codes, replay", () => {
  const secret = newSecret();
  const now = 1_700_000_000_000;
  const cur = hotp(secret, Math.floor(now / 30000));
  const prev = hotp(secret, Math.floor(now / 30000) - 1);
  const old = hotp(secret, Math.floor(now / 30000) - 3);
  const r = verifyTotp(secret, cur, { now });
  assert.ok(r.ok && r.step === Math.floor(now / 30000));
  assert.ok(verifyTotp(secret, prev, { now }).ok);
  assert.ok(!verifyTotp(secret, old, { now }).ok);
  assert.ok(!verifyTotp(secret, cur, { now, lastStep: r.step }).ok);          // the same code is never accepted twice
  assert.ok(!verifyTotp(secret, prev, { now, lastStep: r.step }).ok);         // nor an older step after a newer one
  for (const bad of ["", "12345", "1234567", "abcdef", null, undefined]) assert.ok(!verifyTotp(secret, bad, { now }).ok);
  assert.match(otpauthUri({ secret, account: "me", issuer: "Hive" }), /^otpauth:\/\/totp\/Hive:me\?secret=/);
});

test("sessions: idle and absolute timeouts, csrf, step-up, cap, destroy", () => {
  let t = 0;
  const s = new SessionStore({ idleMs: 1000, absoluteMs: 5000, max: 2, now: () => t });
  const a = s.create("me");
  assert.equal(s.get(a.id).user, "me");
  assert.ok(s.csrfOk(a.id, a.csrf) && !s.csrfOk(a.id, a.csrf + "x") && !s.csrfOk(a.id, undefined));
  t = 900; assert.ok(s.get(a.id));                                            // activity keeps it alive
  t = 1800; assert.ok(s.get(a.id));
  t = 3000; assert.equal(s.get(a.id), null);                                  // idle
  const b = s.create("me"); t = 3900; s.get(b.id); t = 4800; s.get(b.id); t = 5600; s.get(b.id); t = 8100;
  assert.equal(s.get(b.id), null);                                            // absolute, even though it was active
  const c = s.create("me");
  assert.ok(s.stepUpFresh(c.id, 1000)); t += 900;
  s.get(c.id); t += 900;
  assert.ok(!s.stepUpFresh(c.id, 1000)); s.markStepUp(c.id); assert.ok(s.stepUpFresh(c.id, 1000));
  const d = s.create("me"), e = s.create("me");                               // max 2: the oldest is dropped
  assert.equal(s.get(c.id), null); assert.ok(s.get(d.id) && s.get(e.id));
  s.destroy(d.id); assert.equal(s.get(d.id), null);
  assert.equal(s.get("short"), null); assert.equal(s.get(undefined), null);
});

test("login guard: five free failures, then doubling waits, success clears", () => {
  let t = 0;
  const g = new LoginGuard({ now: () => t });
  for (let i = 0; i < 5; i++) { assert.equal(g.wait(), 0); g.fail(); }
  assert.equal(g.wait(), 0);                                                  // five failures are free
  g.fail(); assert.equal(g.wait(), 30_000);
  t += 30_000; g.fail(); assert.equal(g.wait(), 60_000);
  t += 60_000; g.fail(); assert.equal(g.wait(), 120_000);
  for (let i = 0; i < 20; i++) { t += g.wait(); g.fail(); }
  assert.equal(g.wait(), 3600_000);                                           // capped
  g.succeed(); assert.equal(g.wait(), 0);
});

test("audit: chained, append only, tamper evident, tail", () => {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "aud-")), "audit.log");
  const a = new Audit(f);
  a.record("login", { ok: true }); a.record("shim.enable", { group: "g1", shim: "x", before: "aa", after: "bb" }); a.record("logout");
  assert.deepEqual(verifyAudit(f), { ok: true, count: 3 });
  assert.equal(fs.statSync(f).mode & 0o777, 0o600);
  assert.equal(new Audit(f).record("again"), 4);                              // a restart continues the chain
  assert.equal(verifyAudit(f).count, 4);
  assert.deepEqual(tail(f, 2).map((x) => x.event), ["logout", "again"]);
  const lines = fs.readFileSync(f, "utf8").split("\n").filter(Boolean);
  fs.writeFileSync(f, [lines[0], lines[1].replace("g1", "g2"), ...lines.slice(2)].join("\n") + "\n");
  assert.deepEqual(verifyAudit(f), { ok: false, count: 1, badAt: 2 });
  fs.writeFileSync(f, [lines[0], ...lines.slice(2)].join("\n") + "\n");
  assert.equal(verifyAudit(f).ok, false);                                     // a deleted line breaks the chain too
});

test("totp probe: matches within a step, reports drift, ignores replay, rejects junk", async () => {
  const { probeTotp } = await import("../src/auth/totp.mjs");
  const secret = newSecret(), now = 1_700_000_000_000, step = Math.floor(now / 30000);
  assert.deepEqual(probeTotp(secret, hotp(secret, step), { now }), { ok: true, offset: 0 });
  assert.deepEqual(probeTotp(secret, hotp(secret, step), { now }), { ok: true, offset: 0 });     // no replay state: testing never burns a code
  assert.deepEqual(probeTotp(secret, hotp(secret, step - 1), { now }), { ok: true, offset: -1 });
  assert.equal(probeTotp(secret, hotp(secret, step + 5), { now }).ok, false);
  assert.equal(probeTotp(secret, "12345", { now }).ok, false);
});

test("sessions: edit mode is off at login, expires on its own, can be left, and ends with the session", () => {
  let t = 1_000_000;
  const s = new SessionStore({ now: () => t });
  const { id } = s.create("u");
  assert.equal(s.editActive(id), false);
  s.enterEdit(id, 10 * 60_000);
  assert.equal(s.editActive(id), true);
  t += 9 * 60_000; assert.equal(s.editActive(id), true);
  t += 2 * 60_000; assert.equal(s.editActive(id), false);                      // expired by itself (and still logged in: idle timeout is 15 min)
  s.enterEdit(id, 60_000); s.leaveEdit(id); assert.equal(s.editActive(id), false);
  s.enterEdit(id, 60_000); s.destroy(id); assert.equal(s.editActive(id), false);
});
