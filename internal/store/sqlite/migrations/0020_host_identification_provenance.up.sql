-- How a classification was decided: the source that won, and — when the winner
-- was the inference layer — which rules voted for it.
--
-- Rules are comma-joined, matching how tags are stored on this table.
ALTER TABLE hosts ADD COLUMN device_class_by TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN device_class_rules TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN os_guess_by TEXT NOT NULL DEFAULT '';
ALTER TABLE hosts ADD COLUMN os_guess_rules TEXT NOT NULL DEFAULT '';
