import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { createNcl, checkCall, READ_ALLOW, NclError } from "../src/ncl.mjs";

function fakeHost(handler) {
  const sock = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "ncl-")), "ncl.sock");
  const seen = [];
  const srv = net.createServer((c) => {
    let b = "";
    c.on("data", (d) => { b += d; const i = b.indexOf("\n"); if (i >= 0) { const f = JSON.parse(b.slice(0, i)); seen.push(f); handler(f, c); } });
  });
  return new Promise((r) => srv.listen(sock, () => r({ sock, seen, close: () => srv.close() })));
}

test("the allowlist: unknown commands, unknown or odd arguments, missing required arguments", () => {
  assert.throws(() => checkCall(READ_ALLOW, "groups-delete", {}), (e) => e.code === "not-allowed");
  assert.throws(() => checkCall(READ_ALLOW, "constructor", {}), (e) => e.code === "not-allowed");
  assert.throws(() => checkCall(READ_ALLOW, "groups-list", { sneaky: 1 }), (e) => e.code === "invalid-args");
  assert.throws(() => checkCall(READ_ALLOW, "groups-config-get", {}), /needs id/);
  assert.throws(() => checkCall(READ_ALLOW, "groups-config-get", { id: "../etc" }), /not acceptable/);
  assert.throws(() => checkCall(READ_ALLOW, "projected-show", { group: "a b" }), /not acceptable/);
  assert.throws(() => checkCall(READ_ALLOW, "projected-show", { group: { $ne: 1 } }), /not acceptable/);
  assert.throws(() => checkCall(READ_ALLOW, "groups-list", []), /object/);
  assert.deepEqual(checkCall(READ_ALLOW, "projected-show", { group: "lumen" }), { command: "projected-show", args: { group: "lumen" } });
});

test("a call goes to the socket as one frame and returns the data; errors keep their code", async () => {
  const h = await fakeHost((f, c) => c.write(JSON.stringify(f.command === "groups-list" ? { id: f.id, ok: true, data: [{ id: "g1" }] } : { id: f.id, ok: false, error: { code: "handler-error", message: "boom" } }) + "\n"));
  const ncl = createNcl({ socketPath: h.sock });
  assert.deepEqual(await ncl.call("groups-list"), [{ id: "g1" }]);
  assert.equal(h.seen[0].command, "groups-list");
  await assert.rejects(ncl.call("shim-pool"), (e) => e instanceof NclError && e.code === "handler-error" && e.message === "boom");
  assert.equal(h.seen.length, 2);
  await assert.rejects(ncl.call("groups-delete"), (e) => e.code === "not-allowed");
  assert.equal(h.seen.length, 2);                                               // a refused call never reaches the socket
  h.close();
});

test("a reply for another request, garbage, silence and a missing socket are all errors", async () => {
  const wrong = await fakeHost((f, c) => c.write(JSON.stringify({ id: "other", ok: true, data: 1 }) + "\n"));
  await assert.rejects(createNcl({ socketPath: wrong.sock }).call("groups-list"), (e) => e.code === "bad-reply");
  wrong.close();
  const junk = await fakeHost((f, c) => c.write("not json\n"));
  await assert.rejects(createNcl({ socketPath: junk.sock }).call("groups-list"), (e) => e.code === "bad-reply");
  junk.close();
  const silent = await fakeHost(() => {});
  await assert.rejects(createNcl({ socketPath: silent.sock, timeoutMs: 100 }).call("groups-list"), (e) => e.code === "timeout");
  silent.close();
  await assert.rejects(createNcl({ socketPath: "/nonexistent/ncl.sock" }).call("groups-list"), (e) => e.code === "unreachable");
});

test("write commands: only the listed ones, with only the listed arguments (never env)", async () => {
  const { ALL_ALLOW } = await import("../src/ncl.mjs");
  assert.deepEqual(checkCall(ALL_ALLOW, "shim-grant", { group: "g1", shim: "srv/tool" }), { command: "shim-grant", args: { group: "g1", shim: "srv/tool" } });
  assert.throws(() => checkCall(ALL_ALLOW, "shim-grant", { group: "g1", shim: "srv/tool", env: "{}" }), /not accepted/);
  assert.throws(() => checkCall(ALL_ALLOW, "shim-grant", { group: "g1", shim: "Srv/Tool" }), /not acceptable/);
  assert.throws(() => checkCall(ALL_ALLOW, "shim-grant", { group: "g1" }), /needs shim/);
  assert.throws(() => checkCall(ALL_ALLOW, "groups-delete", { id: "g1" }), (e) => e.code === "not-allowed");
  assert.throws(() => checkCall(ALL_ALLOW, "groups-config-update", { id: "g1" }), (e) => e.code === "not-allowed");
  assert.throws(() => checkCall(READ_ALLOW, "shim-grant", { group: "g1", shim: "srv/tool" }), (e) => e.code === "not-allowed");
});
