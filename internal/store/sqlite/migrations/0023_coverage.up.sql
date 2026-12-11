-- Rule coverage and collector health (2.0 E6).
--
-- rule_coverage holds, per inference rule and identity probe, the counts from
-- the latest rebuild and the last time it fired. The counts are derived from
-- the log on every rebuild; last_fired is the part the log cannot keep (a rule
-- that fired on a device since forgotten), so it never moves backward. A rule
-- or probe with no row has never fired.
CREATE TABLE IF NOT EXISTS rule_coverage (
	kind       TEXT    NOT NULL, -- rule | identity
	id         TEXT    NOT NULL, -- rule id or identifier kind
	hosts      INTEGER NOT NULL DEFAULT 0,
	decided    INTEGER NOT NULL DEFAULT 0,
	last_fired TEXT,
	PRIMARY KEY (kind, id)
);

-- collector_samples holds one row per completed collection cycle with the
-- number of devices it reported: the history the collapse warning takes its
-- median from. Pruned to the health window.
CREATE TABLE IF NOT EXISTS collector_samples (
	collector TEXT    NOT NULL,
	at        TEXT    NOT NULL,
	count     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_collector_samples_at ON collector_samples (at);
