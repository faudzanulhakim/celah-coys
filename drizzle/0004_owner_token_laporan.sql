ALTER TABLE scans ADD COLUMN owner_token TEXT;
--> statement-breakpoint
CREATE UNIQUE INDEX scans_owner_token_unique ON scans (owner_token);
