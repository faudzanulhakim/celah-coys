// Helper murni perlindungan abuse + retensi laporan CELAH mandiri.
// Dipisah dari server.ts agar bisa diunit-test tanpa jaringan.

export class SlidingWindowLimiter {
  private hits = new Map<string, number[]>();

  constructor(
    private readonly limit: number,
    private readonly windowMs: number,
  ) {}

  /** Catat satu hit bila masih di bawah batas; true bila diizinkan. */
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

  /** Batalkan hit terakhir (mis. scan gagal validasi tidak memakan kuota). */
  refund(key: string): void {
    this.hits.get(key)?.pop();
  }

  count(key: string, now = Date.now()): number {
    return (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs).length;
  }
}

/** Laporan kedaluwarsa bila selesai (atau dibuat) sebelum cutoff retensi. */
export function isReportExpired(
  finishedAtMs: number | null,
  createdAtMs: number,
  retentionMs: number,
  now = Date.now(),
): boolean {
  if (retentionMs <= 0) return false;
  return (finishedAtMs ?? createdAtMs) < now - retentionMs;
}
