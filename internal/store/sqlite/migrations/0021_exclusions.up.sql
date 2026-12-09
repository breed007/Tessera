-- Exclusions (2.0 E2): one model for leaving an address, range, interface or
-- name alone. Operator workflow state, kept outside the observation log.
--
-- Times are RFC3339 text; an empty string means "not set" (no expiry, not
-- approved, never resolved). resolved holds the comma-joined addresses an FQDN
-- target last resolved to, so a restart with DNS down still excludes them.
CREATE TABLE IF NOT EXISTS exclusions (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	target      TEXT NOT NULL,
	kind        TEXT NOT NULL,
	reach       TEXT NOT NULL,
	reason      TEXT NOT NULL DEFAULT '',
	origin      TEXT NOT NULL,
	created_at  TEXT NOT NULL,
	created_by  TEXT NOT NULL DEFAULT '',
	expires_at  TEXT NOT NULL DEFAULT '',
	approved_at TEXT NOT NULL DEFAULT '',
	approved_by TEXT NOT NULL DEFAULT '',
	resolved    TEXT NOT NULL DEFAULT '',
	resolved_at TEXT NOT NULL DEFAULT ''
);

-- The 1.x "ignored" flag becomes a no-alert exclusion, so nothing an operator
-- suppressed reappears. The host's stable id names its identity: a MAC when it
-- had one, otherwise the address it was keyed by. The hosts table holds the
-- last reconciled state, which is what the operator saw as ignored.
INSERT INTO exclusions (target, kind, reach, reason, origin, created_at, created_by)
SELECT substr(stable_id, 5), 'mac', 'no-alert', 'Ignored in Tessera 1.x', 'operator',
       strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration'
  FROM hosts WHERE ignored = 1 AND stable_id LIKE 'mac:%';
INSERT INTO exclusions (target, kind, reach, reason, origin, created_at, created_by)
SELECT substr(stable_id, 4), 'ip', 'no-alert', 'Ignored in Tessera 1.x', 'operator',
       strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), 'migration'
  FROM hosts WHERE ignored = 1 AND stable_id LIKE 'ip:%';
