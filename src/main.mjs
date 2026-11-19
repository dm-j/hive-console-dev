#!/usr/bin/env node
// Entry point. Config: HIVE_CONSOLE_CONFIG (JSON), written by hive-infra. Binds to the address in the config (loopback by default).
import fs from "node:fs";
import { createServer } from "./server.mjs";
import { createNcl } from "./ncl.mjs";
import { SessionStore } from "./auth/session.mjs";
import { LoginGuard } from "./auth/guard.mjs";
import { Audit } from "./audit.mjs";
import { loadCredentials } from "./credentials.mjs";

export function validateConfig(raw) {
  const c = { bind: "127.0.0.1", port: 8480, ...raw };
  for (const k of ["socketPath", "credentialsFile", "auditFile"]) if (typeof c[k] !== "string" || !c[k].startsWith("/")) throw new Error(`config.${k} must be an absolute path`);
  if (c.editMinutes !== undefined && (!Number.isInteger(c.editMinutes) || c.editMinutes < 1 || c.editMinutes > 30)) throw new Error("config.editMinutes must be 1 to 30");
  if (!Number.isInteger(c.port) || c.port < 1 || c.port > 65535) throw new Error("config.port must be a port number");
  if (!Array.isArray(c.allowedHosts) || !c.allowedHosts.length || c.allowedHosts.some((h) => typeof h !== "string" || !/^[a-z0-9.\-]+(:\d+)?$/i.test(h))) throw new Error("config.allowedHosts must list the host names (with port) the page answers to");
  if (!["127.0.0.1", "::1", "localhost"].includes(c.bind) && c.allowPublicBind !== true) throw new Error("config.bind is not loopback; set allowPublicBind: true only behind TLS and a firewall rule you have decided on");
  return c;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const config = validateConfig(JSON.parse(fs.readFileSync(process.env.HIVE_CONSOLE_CONFIG ?? "/state/config.json", "utf8")));
  loadCredentials(config.credentialsFile);                                  // refuse to start without a valid, private login record
  const srv = createServer({ config, ncl: createNcl({ socketPath: config.socketPath }), sessions: new SessionStore(), guard: new LoginGuard(), audit: new Audit(config.auditFile) });
  srv.listen(config.port, config.bind, () => process.stdout.write(JSON.stringify({ t: new Date().toISOString(), svc: "console", listening: `${config.bind}:${config.port}` }) + "\n"));
  for (const s of ["SIGTERM", "SIGINT"]) process.on(s, () => srv.close(() => process.exit(0)));
}
