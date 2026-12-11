-- An optional end for an API token (2.0 U7). Empty means it never expires;
-- otherwise the moment after which the token is refused.
ALTER TABLE api_tokens ADD COLUMN expires_at TEXT NOT NULL DEFAULT '';
