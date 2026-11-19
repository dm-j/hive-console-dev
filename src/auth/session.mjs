// Server-side sessions: a random id (kept hashed), an idle and an absolute timeout, a CSRF token, and a "step-up" stamp for actions that
// need the second factor again. In memory only: a restart logs everyone out, which is the safe direction.
import crypto from "node:crypto";

const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
const b64u = (n) => crypto.randomBytes(n).toString("base64url");

export class SessionStore {
  constructor({ idleMs = 15 * 60_000, absoluteMs = 8 * 3600_000, max = 20, now = Date.now } = {}) {
    Object.assign(this, { idleMs, absoluteMs, max, now });
    this.map = new Map();
  }
  create(user) {
    this.sweep();
    while (this.map.size >= this.max) this.map.delete(this.map.keys().next().value);       // the oldest goes
    const id = b64u(32), t = this.now();
    this.map.set(sha(id), { user, csrf: b64u(24), created: t, seen: t, stepUp: t, editUntil: 0 });
    return { id, csrf: this.map.get(sha(id)).csrf };
  }
  get(id) {
    if (typeof id !== "string" || id.length < 20 || id.length > 100) return null;
    const k = sha(id), s = this.map.get(k), t = this.now();
    if (!s) return null;
    if (t - s.seen > this.idleMs || t - s.created > this.absoluteMs) { this.map.delete(k); return null; }
    s.seen = t;
    return { user: s.user, csrf: s.csrf, stepUp: s.stepUp, editLeftMs: Math.max(0, s.editUntil - t) };
  }
  /** Constant-time CSRF check against the session's token. */
  csrfOk(id, token) {
    const s = this.get(id);
    if (!s || typeof token !== "string") return false;
    const a = Buffer.from(s.csrf), b = Buffer.from(token);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }
  markStepUp(id) { const s = this.map.get(sha(id)); if (s) s.stepUp = this.now(); }
  stepUpFresh(id, maxAgeMs = 5 * 60_000) { const s = this.get(id); return !!s && this.now() - s.stepUp <= maxAgeMs; }
  /** Edit mode: off by default, switched on for a limited time after the second factor was shown again, off again on expiry or request. */
  enterEdit(id, ttlMs) { const s = this.map.get(sha(id)); if (s) s.editUntil = this.now() + ttlMs; }
  leaveEdit(id) { const s = this.map.get(sha(id)); if (s) s.editUntil = 0; }
  editActive(id) { const s = this.get(id); return !!s && s.editLeftMs > 0; }
  destroy(id) { if (typeof id === "string") this.map.delete(sha(id)); }
  destroyAll() { this.map.clear(); }
  sweep() { const t = this.now(); for (const [k, s] of this.map) if (t - s.seen > this.idleMs || t - s.created > this.absoluteMs) this.map.delete(k); }
}
