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

export const kevCache = sqliteTable("kev_cache", {
  id: integer("id").primaryKey(),
  cveIdsJson: text("cve_ids_json").notNull(),
  fetchedAt: integer("fetched_at", { mode: "timestamp_ms" }).notNull(),
});
