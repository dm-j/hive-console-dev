#!/usr/bin/env node
// Operator tooling, run on the host (never through the page):
//   node src/cli.mjs init-login <credentials file> <user>      password on stdin (never on the command line); prints the TOTP secret once
//   node src/cli.mjs check-totp <credentials file>              6-digit code on stdin; says whether it matches (stores nothing, burns no code)
//   node src/cli.mjs audit-verify <audit file>                  checks the hash chain
//   node src/cli.mjs audit-tail <audit file> [n]
import fs from "node:fs";
import { createCredentials } from "./credentials.mjs";
import { otpauthUri, probeTotp } from "./auth/totp.mjs";
import { loadCredentials } from "./credentials.mjs";
import { verifyAudit, tail } from "./audit.mjs";

const [cmd, a, b] = process.argv.slice(2);
if (cmd === "init-login" && a && b) {
  const password = fs.readFileSync(0, "utf8").replace(/\r?\n$/, "");
  const secret = createCredentials(a, { user: b, password });
  process.stdout.write(`Login written to ${a} (mode 600).\nEnrol this in an authenticator app, then discard this output:\n  secret: ${secret}\n  ${otpauthUri({ secret, account: b, issuer: "Hive console" })}\n`);
} else if (cmd === "check-totp" && a) {
  const r = probeTotp(loadCredentials(a).totpSecret, fs.readFileSync(0, "utf8").trim());
  process.stdout.write(r.ok ? `code OK${r.offset ? ` (your authenticator's clock is ${Math.abs(r.offset) * 30} s ${r.offset < 0 ? "behind" : "ahead of"} this host's: fine, but worth fixing)` : " (clocks agree)"}\n` : `code NOT accepted (${r.reason}). Check the secret was entered exactly, and both clocks are right.\n`);
  process.exit(r.ok ? 0 : 1);
} else if (cmd === "audit-verify" && a) {
  const r = verifyAudit(a);
  process.stdout.write(JSON.stringify(r) + "\n");
  process.exit(r.ok ? 0 : 2);
} else if (cmd === "audit-tail" && a) {
  for (const e of tail(a, Number(b) || 20)) process.stdout.write(JSON.stringify(e) + "\n");
} else { process.stderr.write("usage: cli.mjs init-login <file> <user> | check-totp <file> | audit-verify <file> | audit-tail <file> [n]\n"); process.exit(64); }
