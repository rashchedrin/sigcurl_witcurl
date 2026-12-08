// Fixed-window rate limits. The decision is the Bend core's `admit`; the
// counting here follows `window` in laws/core.bend exactly (used grows by
// one exactly when admit says yes), so the law window_bound covers it:
// no window ever admits more than its budget.

import * as Core from "./core.ts";

export type Limit = { budget: number; windowMs: number };

export class Limiter {
  private windows = new Map<string, { start: number; used: number; ms: number }>();
  now: () => number = Date.now;

  // true when the request is admitted (and counted)
  take(key: string, l: Limit): boolean {
    const t = this.now();
    let w = this.windows.get(key);
    if (!w || t - w.start >= l.windowMs) {
      w = { start: t, used: 0, ms: l.windowMs };
      this.windows.set(key, w);
    }
    const ok = Core.admit(w.used, l.budget);
    if (ok) w.used++;
    if (this.windows.size > 100_000) this.sweep(t);
    return ok;
  }

  private sweep(t: number): void {
    for (const [k, w] of this.windows) if (t - w.start >= w.ms) this.windows.delete(k);
  }
}
