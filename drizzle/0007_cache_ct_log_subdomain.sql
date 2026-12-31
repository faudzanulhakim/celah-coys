CREATE TABLE ct_cache (
  domain TEXT PRIMARY KEY,
  names_json TEXT NOT NULL,
  total_found INTEGER NOT NULL,
  fetched_at INTEGER NOT NULL
);
