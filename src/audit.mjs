// Append-only audit log, one JSON line per event, each carrying the hash of the line before it, so an edit or a deletion in the middle is
// detectable. Never holds secrets or message text: who, when, what, and hashes of before and after. The page has no way to edit it.
import fs from "node:fs";
import crypto from "node:crypto";

const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const ZERO = "0".repeat(64);

export class Audit {
  constructor(file, { now = () => new Date() } = {}) {
    this.file = file; this.now = now;
    this.last = ZERO; this.seq = 0;
    if (fs.existsSync(file)) {
      const lines = fs.readFileSync(file, "utf8").split("\n").filter(Boolean);
      if (lines.length) { const j = JSON.parse(lines[lines.length - 1]); this.last = j.hash; this.seq = j.seq; }
    }
  }
  /** event: a short name; fields: plain data (no secrets). */
  record(event, fields = {}) {
    const body = { seq: this.seq + 1, ts: this.now().toISOString(), event, ...fields, prev: this.last };
    const hash = sha(JSON.stringify(body));
    const fd = fs.openSync(this.file, "a", 0o600);
    try { fs.writeSync(fd, JSON.stringify({ ...body, hash }) + "\n"); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    this.last = hash; this.seq = body.seq;
    return body.seq;
  }
}

export function verifyAudit(file) {
  if (!fs.existsSync(file)) return { ok: true, count: 0 };
  let prev = ZERO, n = 0;
  for (const line of fs.readFileSync(file, "utf8").split("\n").filter(Boolean)) {
    let j;
    try { j = JSON.parse(line); } catch { return { ok: false, count: n, badAt: n + 1 }; }
    const { hash, ...body } = j;
    if (j.prev !== prev || j.seq !== n + 1 || sha(JSON.stringify(body)) !== hash) return { ok: false, count: n, badAt: n + 1 };
    prev = hash; n++;
  }
  return { ok: true, count: n };
}

export function tail(file, count = 20) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, "utf8").split("\n").filter(Boolean).slice(-count).map((l) => JSON.parse(l));
}
