-- KaliMech database (Cloudflare D1)
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  verified_at INTEGER,
  created_at INTEGER NOT NULL,
  terms_version TEXT NOT NULL,
  terms_accepted_at INTEGER NOT NULL,
  marketing_opt_in INTEGER NOT NULL DEFAULT 0,
  last_login_at INTEGER,
  lang TEXT NOT NULL DEFAULT 'en',
  totp_enc TEXT,
  totp_pending_enc TEXT,
  totp_last_step INTEGER NOT NULL DEFAULT 0,
  recovery TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  device TEXT NOT NULL DEFAULT '',
  last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS tokens(
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK(kind IN ('verify','reset')),
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pending(
  token_hash TEXT PRIMARY KEY,
  email TEXT NOT NULL COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  terms_version TEXT NOT NULL,
  terms_accepted_at INTEGER NOT NULL,
  marketing_opt_in INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  lang TEXT NOT NULL DEFAULT 'en'
);
CREATE TABLE IF NOT EXISTS devices(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_hash TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  PRIMARY KEY(user_id, device_hash)
);
CREATE TABLE IF NOT EXISTS designs(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, part TEXT NOT NULL, setup TEXT NOT NULL, bom TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS downloads(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  part TEXT NOT NULL, setup TEXT NOT NULL, file TEXT NOT NULL, at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS projects(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS project_items(
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  design_id INTEGER NOT NULL REFERENCES designs(id) ON DELETE CASCADE,
  qty INTEGER NOT NULL,
  PRIMARY KEY(project_id, design_id)
);
CREATE TABLE IF NOT EXISTS tickets(hash TEXT PRIMARY KEY, uid INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, exp INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS rl(k TEXT PRIMARY KEY, n INTEGER NOT NULL, reset INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS pending_email ON pending(email);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS tokens_user ON tokens(user_id);
CREATE INDEX IF NOT EXISTS designs_user ON designs(user_id);
CREATE INDEX IF NOT EXISTS downloads_user ON downloads(user_id, at);
CREATE INDEX IF NOT EXISTS projects_user ON projects(user_id);
