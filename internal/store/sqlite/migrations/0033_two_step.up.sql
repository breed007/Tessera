-- Two-step sign-in with authenticator-app codes (2.1.0).
--
-- totp_secret is the account's TOTP key, sealed with the server's master key
-- (secret.key) the same way stored controller credentials are; '' means the
-- account has not set it up. totp_last_step is the newest 30-second time step
-- a code was accepted for, so a code cannot be used twice.
ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;

-- Single-use recovery codes, kept as the SHA-256 of the code. They are hashed
-- rather than sealed, so they still work after a restore onto a server with a
-- different secret.key, which is when they are needed most.
CREATE TABLE recovery_codes (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id   INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
	code_hash TEXT    NOT NULL,
	used_at   TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX idx_recovery_codes_user ON recovery_codes (user_id);

-- two_step marks a session that passed the code step. A session without it
-- (a password-only sign-in, including one made by an older version against
-- this database) is refused for any account that has two-step sign-in on and
-- for every administrator.
ALTER TABLE sessions ADD COLUMN two_step INTEGER NOT NULL DEFAULT 0;

-- Two-step sign-in is required for administrators. A session opened before
-- this upgrade passed only the password, so administrators sign in again and
-- set up their authenticator app. Operators and viewers stay signed in.
DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE role = 'admin');
