CREATE TABLE owner_challenges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL,
  owner_token_hash TEXT NOT NULL,
  challenge_token_hash TEXT NOT NULL UNIQUE,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_attempt_at INTEGER,
  consumed_at INTEGER,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE INDEX owner_challenges_owner_domain_idx ON owner_challenges (owner_token_hash, domain);
--> statement-breakpoint
CREATE INDEX owner_challenges_domain_created_idx ON owner_challenges (domain, created_at);
--> statement-breakpoint
CREATE TABLE verified_domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL,
  owner_token_hash TEXT NOT NULL,
  method TEXT NOT NULL,
  verified_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_deep_scan_at INTEGER,
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX verified_domains_owner_domain_unique ON verified_domains (owner_token_hash, domain);
--> statement-breakpoint
CREATE INDEX verified_domains_domain_idx ON verified_domains (domain);
