// The page's only way to touch NanoClaw: the host's ncl socket, through an ALLOWLIST. The socket gives the caller host authority with no
// group scoping, so nothing the browser sends is forwarded as it is: a command must be on the list, its arguments must be exactly the
// listed ones, and each value must pass its check. Version 1 is read-only; the write commands are added one release at a time.
import net from "node:net";
import crypto from "node:crypto";

export class NclError extends Error {
  constructor(code, message) { super(message); this.name = "NclError"; this.code = code; }
}

const ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}$/;
const id = (v) => typeof v === "string" && ID.test(v);

/** command -> { args: { name: check(value) -> boolean } }. Every listed argument is optional unless `required`. */
export const READ_ALLOW = Object.freeze({
  "groups-list": { args: {} },
  "groups-config-get": { args: { id }, required: ["id"] },
  "projected-show": { args: { group: id }, required: ["group"] },
  "messaging-groups-list": { args: {} },
  "wirings-list": { args: {} },
  "shim-list": { args: { group: id } },
  "shim-pool": { args: {} },
});

export function checkCall(allow, command, args = {}) {
  const spec = Object.hasOwn(allow, command) ? allow[command] : undefined;
  if (!spec) throw new NclError("not-allowed", `command ${JSON.stringify(String(command).slice(0, 60))} is not available here`);
  if (args === null || typeof args !== "object" || Array.isArray(args)) throw new NclError("invalid-args", "arguments must be an object");
  for (const [k, v] of Object.entries(args)) {
    const check = Object.hasOwn(spec.args, k) ? spec.args[k] : undefined;
    if (!check) throw new NclError("invalid-args", `argument ${JSON.stringify(k.slice(0, 40))} is not accepted by ${command}`);
    if (!check(v)) throw new NclError("invalid-args", `argument ${k} is not acceptable`);
  }
  for (const r of spec.required ?? []) if (!(r in args)) throw new NclError("invalid-args", `${command} needs ${r}`);
  return { command, args: { ...args } };
}

export function createNcl({ socketPath, timeoutMs = 10_000, allow = READ_ALLOW, maxBytes = 4 * 1024 * 1024 }) {
  return {
    allow,
    async call(command, args = {}) {
      const frame = { id: crypto.randomUUID(), ...checkCall(allow, command, args) };
      return new Promise((resolve, reject) => {
        const sock = net.createConnection(socketPath);
        let buf = "", done = false;
        const finish = (fn, v) => { if (done) return; done = true; clearTimeout(timer); sock.destroy(); fn(v); };
        const timer = setTimeout(() => finish(reject, new NclError("timeout", "NanoClaw did not answer in time")), timeoutMs);
        sock.on("connect", () => sock.write(JSON.stringify(frame) + "\n"));
        sock.on("data", (c) => {
          buf += c.toString("utf8");
          if (buf.length > maxBytes) return finish(reject, new NclError("too-large", "the answer was too large"));
          const nl = buf.indexOf("\n");
          if (nl < 0) return;
          let r;
          try { r = JSON.parse(buf.slice(0, nl)); } catch { return finish(reject, new NclError("bad-reply", "NanoClaw sent something unreadable")); }
          if (r.id !== frame.id) return finish(reject, new NclError("bad-reply", "the answer was for a different request"));
          if (r.ok) finish(resolve, r.data);
          else finish(reject, new NclError(String(r.error?.code ?? "error"), String(r.error?.message ?? "the request failed")));
        });
        sock.on("error", (e) => finish(reject, new NclError("unreachable", `cannot reach NanoClaw (${e.code ?? "error"})`)));
        sock.on("close", () => finish(reject, new NclError("unreachable", "NanoClaw closed the connection")));
      });
    },
  };
}
