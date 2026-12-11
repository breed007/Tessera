-- Inference results an operator overrode (2.0 E7).
--
-- Part of the entity layer: rewritten on every rebuild from the log, which
-- holds both the operator's value and the evidence it overruled. One row per
-- host and attribute where the two disagree. Rules are comma-joined, as on
-- hosts.
CREATE TABLE IF NOT EXISTS displaced_verdicts (
	host_id    INTEGER NOT NULL,
	stable_id  TEXT    NOT NULL,
	attribute  TEXT    NOT NULL,
	manual     TEXT    NOT NULL,
	manual_at  TEXT    NOT NULL,
	value      TEXT    NOT NULL,
	source     TEXT    NOT NULL,
	confidence INTEGER NOT NULL DEFAULT 0,
	rules      TEXT    NOT NULL DEFAULT '',
	PRIMARY KEY (host_id, attribute)
);
