-- The changes view and "since you last looked" (2.0 U4).
--
-- recorded_at is when the event was written. It differs from `at` for a
-- departure reported late (a collapse hold that ended, a catch-up run), whose
-- `at` is when the device was last seen. "Since you last looked" means
-- recorded since, so a late report is never lost behind an earlier `at`.
-- Rows written before this migration were recorded when they happened.
--
-- cause names why several events were reported together: `held` (a collector
-- hold ended), `catch_up` (the first run after a long gap) or `returned`
-- (devices back after a held report). Events with the same cause and
-- recorded_at form one group in the changes view.
--
-- target names what an event is about when it is not a device: the target of
-- an exclusion, or the collector a health event concerns.
ALTER TABLE events ADD COLUMN recorded_at TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN cause TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN target TEXT NOT NULL DEFAULT '';
UPDATE events SET recorded_at = at WHERE recorded_at = '';
CREATE INDEX IF NOT EXISTS idx_events_recorded ON events (recorded_at);

-- Where each user last looked at the changes view: the newest event id they
-- were shown, and when. Removed with the user.
CREATE TABLE IF NOT EXISTS user_changes_seen (
	user_id  INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
	event_id INTEGER NOT NULL,
	seen_at  TEXT    NOT NULL
);
