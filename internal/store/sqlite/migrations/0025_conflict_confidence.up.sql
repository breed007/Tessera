-- The strongest confidence behind each side of a conflict (2.0 B1). The
-- address map's identity chip reads it: a disagreement about the operating
-- system marks a tile only when both sides are confident.
ALTER TABLE conflicts ADD COLUMN conf_a INTEGER NOT NULL DEFAULT 0;
ALTER TABLE conflicts ADD COLUMN conf_b INTEGER NOT NULL DEFAULT 0;
