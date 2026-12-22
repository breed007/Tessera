-- Sessions are kept by the SHA-256 of their token, never the token itself
-- (2.0 R2). With the plain token in the table, anyone holding a copy of the
-- database (a backup, a support copy) held working sign-ins. API tokens were
-- already stored this way.
--
-- The plain tokens cannot be converted in place without keeping them readable
-- until each session ends, so every existing session is dropped: everyone
-- signs in again once after the upgrade.
DROP TABLE sessions;

CREATE TABLE sessions (
    token_hash TEXT    PRIMARY KEY,           -- hex SHA-256 of the cookie token
    user_id    INTEGER NOT NULL,
    username   TEXT    NOT NULL,
    role       TEXT    NOT NULL,
    expires_at TEXT    NOT NULL
);
CREATE INDEX idx_sessions_expiry ON sessions (expires_at);
CREATE INDEX idx_sessions_user ON sessions (user_id);
