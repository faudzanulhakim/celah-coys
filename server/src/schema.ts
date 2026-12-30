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
  partialJson: text("partial_json"),
  resultJson: text("result_json"),
  createdAt: integer("created_at", { mode: "timestamp_ms" })
    .notNull()
    .$defaultFn(() => new Date()),
  finishedAt: integer("finished_at", { mode: "timestamp_ms" }),
});

export const kevCache = sqliteTable("kev_cache", {
  id: integer("id").primaryKey(),
  cveIdsJson: text("cve_ids_json").notNull(),
  fetchedAt: integer("fetched_at", { mode: "timestamp_ms" }).notNull(),
});
