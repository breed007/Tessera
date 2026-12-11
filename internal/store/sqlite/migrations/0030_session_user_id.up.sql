-- Sessions belong to an account by id, not by name (2.0 U7). Keyed on the
-- name, a renamed account's sessions were not ended, and an account later
-- created under the old name inherited them. Existing sessions are matched to
-- their account once here; one whose account is gone keeps 0 and is refused.
ALTER TABLE sessions ADD COLUMN user_id INTEGER NOT NULL DEFAULT 0;
UPDATE sessions SET user_id = COALESCE((SELECT id FROM users WHERE users.username = sessions.username), 0);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
