import { integer, sqliteTable, text } from "drizzle-orm/sqlite-core";

export const scans = sqliteTable("scans", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  target: text("target").notNull(),
  finalUrl: text("final_url"),
  status: text("status", { enum: ["running", "done", "error"] }).notNull(),
  stage: text("stage").notNull(),
  verdict: text("verdict", { enum: ["danger", "possible", "safe", "unverified"] }),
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

// No-login domain monitoring: one secret owner token per browser owns
// its monitor list. Baseline = scan result + finding IDs when the
// monitor was created; periodic checks only re-match the stored stack
// against advisory sources, without rescanning the target.
export const monitors = sqliteTable("monitors", {
  id: integer("id").primaryKey({ autoIncrement: true }),
  target: text("target").notNull(),
  ownerToken: text("owner_token").notNull(),
  webhookUrl: text("webhook_url"),
  baselineJson: text("baseline_json").notNull(),
  lastVerdict: text("last_verdict", { enum: ["danger", "possible", "safe", "unverified"] }),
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

// No-login verified-owner mode: a single-use verification challenge
// bound to the hash of the browser's secret owner token + the hash of
// the proof token. Raw tokens are never stored on the server. A matching
// proof -> a verified_domains row valid for 30 days, revocable by the
// token owner.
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

// Cache of crt.sh CT-log results per registrable domain (24 hours):
// crt.sh is slow and easily overloaded, so subdomain names already read
// are not requested again on every scan. Only successes are cached.
export const ctCache = sqliteTable("ct_cache", {
  domain: text("domain").primaryKey(),
  namesJson: text("names_json").notNull(),
  totalFound: integer("total_found").notNull(),
  fetchedAt: integer("fetched_at", { mode: "timestamp_ms" }).notNull(),
});

// Cache of NVD API 2.0 responses per CPE+version (24 hours): NVD allows
// 5 requests/30 seconds without an API key, so the same result is not
// requested again on every scan. Only successful responses are cached.
export const nvdCache = sqliteTable("nvd_cache", {
  cacheKey: text("cache_key").primaryKey(),
  responseJson: text("response_json").notNull(),
  fetchedAt: integer("fetched_at", { mode: "timestamp_ms" }).notNull(),
});
