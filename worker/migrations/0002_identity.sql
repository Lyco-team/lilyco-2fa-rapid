-- Identity service schema (migrated from KV).
CREATE TABLE IF NOT EXISTS identities (
  username TEXT PRIMARY KEY,
  data TEXT NOT NULL,          -- AES-GCM encrypted JSON (TOTP secret, passkeys, grants, entries)
  created_at INTEGER NOT NULL
);

-- Everything that used to be a short-lived KV key: password hashes, OAuth
-- clients, authorization codes, access/refresh tokens, replay markers,
-- rate-limit counters and pending WebAuthn challenges.
CREATE TABLE IF NOT EXISTS secrets (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  expires_at INTEGER
);
CREATE INDEX IF NOT EXISTS secrets_expiry ON secrets(expires_at);
