ALTER TABLE scans ADD COLUMN share_token TEXT;
--> statement-breakpoint
CREATE UNIQUE INDEX scans_share_token_unique ON scans (share_token);
