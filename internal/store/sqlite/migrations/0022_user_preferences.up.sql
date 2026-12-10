-- Per-user interface preferences (docs/design-2.0.md §4): appearance, text
-- size and density. One row per user, created on the first save; a user with
-- no row gets the defaults. Keyed by id so a rename keeps the row, and removed
-- with the user.
--
-- Numbered 0022 rather than 0021 because the exclusions work (E2) claims 0021
-- on a parallel branch. Versions are tracked by name, so the gap is harmless.
CREATE TABLE IF NOT EXISTS user_preferences (
	user_id    INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
	appearance TEXT NOT NULL,
	text_size  TEXT NOT NULL,
	density    TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
