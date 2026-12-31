import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const scans = sqliteTable("scans", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  target: text("target").notNull(),
  finalUrl: text("final_url"),
  status: text("status", { enum: ["running", "done", "error"] }).notNull(),
  stage: text("stage").notNull(),
  verdict: text("verdict", { enum: ["bahaya", "kemungkinan", "aman", "belum"] }),
  dangerCount: integer("danger_count").notNull().default(0),
  possibleCount: integer("possible_count").notNull().default(0),
  error: text("error"),
  shareToken: text("share_token").unique(),
  ownerToken: text("owner_token").unique(),
  partialJson: text("partial_json"),
  resultJson: text("result_json"),
  createdAt: integer("created_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
  finishedAt: integer("finished_at", { mode: "timestamp_ms" }),
});

// Pantauan domain tanpa login: satu token pemilik rahasia per browser
// menguasai daftar pantauannya. Baseline = hasil scan + ID temuan saat
// pantauan dibuat; pemeriksaan berkala hanya mencocokkan ulang stack
// tersimpan ke sumber advisory, tanpa scan ulang ke target.
export const monitors = sqliteTable("monitors", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  target: text("target").notNull(),
  ownerToken: text("owner_token").notNull(),
  webhookUrl: text("webhook_url"),
  baselineJson: text("baseline_json").notNull(),
  lastVerdict: text("last_verdict", { enum: ["bahaya", "kemungkinan", "aman", "belum"] }),
  totalNewCount: integer("total_new_count").notNull().default(0),
  lastAlertJson: text("last_alert_json"),
  lastCheckedAt: integer("last_checked_at", { mode: "timestamp_ms" }),
  lastManualCheckAt: integer("last_manual_check_at", { mode: "timestamp_ms" }),
  createdAt: integer("created_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
});

// Mode pemilik terverifikasi tanpa login: tantangan verifikasi sekali
// pakai terikat hash token pemilik rahasia browser + hash token bukti.
// Token mentah tidak pernah disimpan di server. Bukti cocok -> baris
// verified_domains berlaku 30 hari, bisa dicabut pemilik tokennya.
export const ownerChallenges = sqliteTable("owner_challenges", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  domain: text("domain").notNull(),
  ownerTokenHash: text("owner_token_hash").notNull(),
  challengeTokenHash: text("challenge_token_hash").notNull().unique(),
  attempts: integer("attempts").notNull().default(0),
  lastAttemptAt: integer("last_attempt_at", { mode: "timestamp_ms" }),
  consumedAt: integer("consumed_at", { mode: "timestamp_ms" }),
  expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
  createdAt: integer("created_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
});

export const verifiedDomains = sqliteTable("verified_domains", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  domain: text("domain").notNull(),
  ownerTokenHash: text("owner_token_hash").notNull(),
  method: text("method", { enum: ["dns-txt", "well-known", "meta-tag"] }).notNull(),
  verifiedAt: integer("verified_at", { mode: "timestamp_ms" }).notNull(),
  expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
  lastDeepScanAt: integer("last_deep_scan_at", { mode: "timestamp_ms" }),
  createdAt: integer("created_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
});

export const kevCache = sqliteTable("kev_cache", {
  id: integer("id").primaryKey(),
  cveIdsJson: text("cve_ids_json").notNull(),
  fetchedAt: integer("fetched_at", { mode: "timestamp_ms" }).notNull(),
});

// Cache hasil CT log crt.sh per domain registrable (24 jam): crt.sh
// lambat dan mudah terbebani, jadi nama subdomain yang sudah terbaca
// tidak diminta ulang tiap scan. Hanya hasil sukses yang di-cache.
export const ctCache = sqliteTable("ct_cache", {
  domain: text("domain").primaryKey(),
  namesJson: text("names_json").notNull(),
  totalFound: integer("total_found").notNull(),
  fetchedAt: integer("fetched_at", { mode: "timestamp_ms" }).notNull(),
});

// Cache respons NVD API 2.0 per CPE+versi (24 jam): NVD membatasi
// 5 request/30 detik tanpa API key, jadi hasil yang sama tidak
// diminta ulang tiap scan. Hanya respons sukses yang di-cache.
export const nvdCache = sqliteTable("nvd_cache", {
  cacheKey: text("cache_key").primaryKey(),
  responseJson: text("response_json").notNull(),
  fetchedAt: integer("fetched_at", { mode: "timestamp_ms" }).notNull(),
});
