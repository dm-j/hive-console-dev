// Password hashing: scrypt with a random salt, constant-time comparison. Stored form: scrypt$N$r$p$<salt b64>$<hash b64>
import crypto from "node:crypto";

const N = 2 ** 15, R = 8, P = 1, KEYLEN = 32, MAXMEM = 128 * 1024 * 1024;
export const MIN_LENGTH = 12, MAX_LENGTH = 200;

export function checkPolicy(pw) {
  if (typeof pw !== "string") return "a password is required";
  if ([...pw].length < MIN_LENGTH) return `use at least ${MIN_LENGTH} characters`;
  if (pw.length > MAX_LENGTH) return `use at most ${MAX_LENGTH} characters`;
  if (/^(.)\1+$/.test(pw)) return "that password is one repeated character";
  return null;
}

export function hashPassword(pw) {
  const bad = checkPolicy(pw);
  if (bad) throw new Error(bad);
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(pw.normalize("NFKC"), salt, KEYLEN, { N, r: R, p: P, maxmem: MAXMEM });
  return ["scrypt", N, R, P, salt.toString("base64"), hash.toString("base64")].join("$");
}

// A fixed dummy so that a missing or malformed record costs the same time as a real one.
const DUMMY = { salt: Buffer.alloc(16, 1), hash: Buffer.alloc(KEYLEN, 2) };

export function verifyPassword(pw, stored) {
  let parts = typeof stored === "string" ? stored.split("$") : [];
  let ok = parts.length === 6 && parts[0] === "scrypt";
  const n = ok ? Number(parts[1]) : N, r = ok ? Number(parts[2]) : R, p = ok ? Number(parts[3]) : P;
  if (ok && !(Number.isInteger(n) && n >= 2 ** 14 && n <= 2 ** 20 && (n & (n - 1)) === 0 && r >= 8 && r <= 16 && p >= 1 && p <= 4)) ok = false;
  const salt = ok ? Buffer.from(parts[4], "base64") : DUMMY.salt;
  const want = ok ? Buffer.from(parts[5], "base64") : DUMMY.hash;
  const given = typeof pw === "string" && pw.length <= MAX_LENGTH ? pw : "";
  let got;
  try { got = crypto.scryptSync(given.normalize("NFKC"), salt, want.length || KEYLEN, { N: ok ? n : N, r: ok ? r : R, p: ok ? p : P, maxmem: MAXMEM }); }
  catch { return false; }
  return ok && got.length === want.length && crypto.timingSafeEqual(got, want);
}
