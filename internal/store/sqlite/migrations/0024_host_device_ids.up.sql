-- The device identifiers (2.0 E4) the reconciler grouped into each host,
-- comma-joined like tags. The host page uses them to tell which stored merges
-- still belong to the host after it was re-keyed (2.0 B1).
ALTER TABLE hosts ADD COLUMN device_ids TEXT NOT NULL DEFAULT '';
