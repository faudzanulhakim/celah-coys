DROP TABLE entries;
--> statement-breakpoint
DROP TABLE entry_details;
--> statement-breakpoint
CREATE TABLE scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  final_url TEXT,
  status TEXT NOT NULL,
  stage TEXT NOT NULL,
  verdict TEXT,
  danger_count INTEGER NOT NULL DEFAULT 0,
  possible_count INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  partial_json TEXT,
  result_json TEXT,
  created_at INTEGER NOT NULL,
  finished_at INTEGER
);
--> statement-breakpoint
CREATE TABLE kev_cache (
  id INTEGER PRIMARY KEY,
  cve_ids_json TEXT NOT NULL,
  fetched_at INTEGER NOT NULL
);
