// Login throttling. There is one account, and the usual source address is the loopback end of a tunnel, so the guard is global: every
// failure past the fifth adds a doubling delay (30 s up to 1 h) before the next attempt is even looked at. It slows guessing to a crawl
// without ever permanently locking the owner out; a success clears it.
export class LoginGuard {
  constructor({ free = 5, baseMs = 30_000, maxMs = 3600_000, now = Date.now } = {}) {
    Object.assign(this, { free, baseMs, maxMs, now });
    this.failures = 0; this.until = 0;
  }
  /** Milliseconds to wait before an attempt is accepted (0 = go ahead). */
  wait() { return Math.max(0, this.until - this.now()); }
  fail() {
    this.failures++;
    if (this.failures > this.free) this.until = this.now() + Math.min(this.maxMs, this.baseMs * 2 ** (this.failures - this.free - 1));
  }
  succeed() { this.failures = 0; this.until = 0; }
}
