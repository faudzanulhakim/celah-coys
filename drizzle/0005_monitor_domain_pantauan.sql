CREATE TABLE monitors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  owner_token TEXT NOT NULL,
  webhook_url TEXT,
  baseline_json TEXT NOT NULL,
  last_verdict TEXT,
  total_new_count INTEGER NOT NULL DEFAULT 0,
  last_alert_json TEXT,
  last_checked_at INTEGER,
  last_manual_check_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX monitors_owner_token_idx ON monitors (owner_token);
--> statement-breakpoint
CREATE UNIQUE INDEX monitors_owner_target_unique ON monitors (owner_token, target);
