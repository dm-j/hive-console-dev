// TOTP (RFC 6238, HMAC-SHA1, 6 digits, 30 s) with a one-step window and replay protection. No dependencies.
import crypto from "node:crypto";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(buf) {
  let bits = 0, value = 0, out = "";
  for (const b of buf) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(s) {
  const clean = String(s).toUpperCase().replace(/[\s=-]/g, "");
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const i = ALPHABET.indexOf(ch);
    if (i < 0) throw new Error("not a base32 string");
    value = (value << 5) | i; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

export const newSecret = () => base32Encode(crypto.randomBytes(20));

export function hotp(secretB32, counter, digits = 6) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", base32Decode(secretB32)).update(msg).digest();
  const off = h[h.length - 1] & 15;
  const code = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(code % 10 ** digits).padStart(digits, "0");
}

export const stepOf = (now = Date.now(), stepS = 30) => Math.floor(now / 1000 / stepS);
export const totp = (secretB32, now = Date.now()) => hotp(secretB32, stepOf(now));

/**
 * Check a code. `lastStep` is the newest step already accepted: a code is valid at most once and never for an older step, so a
 * code seen over a shoulder or in a log cannot be replayed. Returns {ok, step}; the caller stores `step` on success.
 */
export function verifyTotp(secretB32, code, { now = Date.now(), lastStep = -1, window = 1 } = {}) {
  if (typeof code !== "string" || !/^\d{6}$/.test(code.trim())) return { ok: false };
  const c = Buffer.from(code.trim());
  const cur = stepOf(now);
  let found = -1;
  for (let s = cur - window; s <= cur + window; s++) {                 // always test every step: the time taken does not say which matched
    const want = Buffer.from(hotp(secretB32, s));
    if (crypto.timingSafeEqual(want, c) && found < 0) found = s;
  }
  if (found < 0 || found <= lastStep) return { ok: false };
  return { ok: true, step: found };
}

/**
 * For the operator's CLI check: does this code match the secret now (within the window)? Unlike verifyTotp it ignores replay state and
 * stores nothing, so testing an enrolment never uses up a code. `offset` is how many 30 s steps the phone is from the host clock.
 */
export function probeTotp(secretB32, code, { now = Date.now(), window = 1 } = {}) {
  if (typeof code !== "string" || !/^\d{6}$/.test(code.trim())) return { ok: false, reason: "not six digits" };
  const c = Buffer.from(code.trim());
  const cur = stepOf(now);
  let offset = null;
  for (let d = -window; d <= window; d++) if (crypto.timingSafeEqual(Buffer.from(hotp(secretB32, cur + d)), c) && offset === null) offset = d;
  return offset === null ? { ok: false, reason: "no match" } : { ok: true, offset };
}

export const otpauthUri = ({ secret, account, issuer }) =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
