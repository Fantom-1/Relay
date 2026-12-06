-- Relay Strict Storage Caps & Anti-Exploit Enforcement

ALTER TABLE files ADD COLUMN upload_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE files ADD COLUMN put_completed INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_files_status_bytes ON files(status, size_bytes);
