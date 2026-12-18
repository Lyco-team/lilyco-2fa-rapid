CREATE TABLE IF NOT EXISTS rapid_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner TEXT NOT NULL,
  collection TEXT NOT NULL,
  data TEXT NOT NULL CHECK(json_valid(data))
);
CREATE INDEX IF NOT EXISTS rapid_listing ON rapid_records(owner, collection, id);
