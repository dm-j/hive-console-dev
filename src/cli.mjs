#!/usr/bin/env node
// Operator tooling, run on the host (never through the page):
//   node src/cli.mjs init-login <credentials file> <user>      password on stdin (never on the command line); prints the TOTP secret once
//   node src/cli.mjs audit-verify <audit file>                  checks the hash chain
//   node src/cli.mjs audit-tail <audit file> [n]
import fs from "node:fs";
import { createCredentials } from "./credentials.mjs";
import { otpauthUri } from "./auth/totp.mjs";
import { verifyAudit, tail } from "./audit.mjs";

const [cmd, a, b] = process.argv.slice(2);
if (cmd === "init-login" && a && b) {
  const password = fs.readFileSync(0, "utf8").replace(/\r?\n$/, "");
  const secret = createCredentials(a, { user: b, password });
  process.stdout.write(`Login written to ${a} (mode 600).\nEnrol this in an authenticator app, then discard this output:\n  secret: ${secret}\n  ${otpauthUri({ secret, account: b, issuer: "Hive console" })}\n`);
} else if (cmd === "audit-verify" && a) {
  const r = verifyAudit(a);
  process.stdout.write(JSON.stringify(r) + "\n");
  process.exit(r.ok ? 0 : 2);
} else if (cmd === "audit-tail" && a) {
  for (const e of tail(a, Number(b) || 20)) process.stdout.write(JSON.stringify(e) + "\n");
} else { process.stderr.write("usage: cli.mjs init-login <file> <user> | audit-verify <file> | audit-tail <file> [n]\n"); process.exit(64); }
