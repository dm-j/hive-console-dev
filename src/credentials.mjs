// The login record: one user, a password hash and the TOTP secret, in a 0600 file written by the operator's tooling (never by the page,
// except to advance lastTotpStep). Written atomically. The secret is needed in the clear to check codes, which is why the file is private.
import fs from "node:fs";
import { hashPassword } from "./auth/password.mjs";
import { newSecret } from "./auth/totp.mjs";

export function loadCredentials(file) {
  const st = fs.statSync(file);
  if (st.mode & 0o077) throw new Error(`${file} must not be readable by anyone but its owner (chmod 600)`);
  const c = JSON.parse(fs.readFileSync(file, "utf8"));
  for (const k of ["user", "passwordHash", "totpSecret"]) if (typeof c[k] !== "string" || !c[k]) throw new Error(`credentials: ${k} is missing`);
  return { ...c, lastTotpStep: Number.isInteger(c.lastTotpStep) ? c.lastTotpStep : -1 };
}

export function saveCredentials(file, c) {
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(c, null, 2) + "\n", { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/** Create or replace the login. Returns the new TOTP secret (shown once, to be enrolled in an authenticator). */
export function createCredentials(file, { user, password }) {
  const secret = newSecret();
  saveCredentials(file, { user, passwordHash: hashPassword(password), totpSecret: secret, lastTotpStep: -1 });
  return secret;
}
