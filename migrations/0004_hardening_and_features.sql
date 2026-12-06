-- One-time upgrade for databases created before session auth, server keys,
-- and Cloudflare Email Service error tracking existed.
-- Run once: npx wrangler d1 execute production-logger-db --remote --file=./migrations/0004_hardening_and_features.sql

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT UNIQUE NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

ALTER TABLE sites ADD COLUMN server_key TEXT;
ALTER TABLE sites ADD COLUMN last_alert_error TEXT;

UPDATE sites SET server_key = 'cl_srv_' || lower(hex(randomblob(16))) WHERE server_key IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_sites_server_key ON sites(server_key);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_logs_project_created ON system_logs(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_project_status ON system_logs(project_id, status);
