// Pure abuse-protection and report-retention helpers for standalone CELAH.
// Kept apart from server.ts so they can be unit-tested without a network.

export class SlidingWindowLimiter {
  private hits = new Map<string, number[]>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
  ) {}

  /** Record one hit if still under the limit; true when allowed. */
  allow(key: string, now = Date.now()): boolean {
    if (this.limit <= 0) return true;
    const kept = (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs);
    if (kept.length >= this.limit) {
      this.hits.set(key, kept);
      return false;
    }
    kept.push(now);
    this.hits.set(key, kept);
    return true;
  }

  /** Undo the last hit (e.g. a scan that failed validation uses no quota). */
  refund(key: string): void {
    this.hits.get(key)?.pop();
  }

  count(key: string, now = Date.now()): number {
    return (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs).length;
  }
}

/** A report is expired when finished (or created) before the retention cutoff. */
export function isReportExpired(
  finishedAtMs: number | null,
  createdAtMs: number,
  retentionMs: number,
  now = Date.now(),
): boolean {
  if (retentionMs <= 0) return false;
  return (finishedAtMs ?? createdAtMs) < now - retentionMs;
}
