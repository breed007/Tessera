-- The oldest Tessera version that can safely read and write this database
-- (2.1.3). One row. Each migration declares whether it breaks older
-- versions (compat.go); one that does raises min_version, in its own
-- transaction, to the version that introduced it. A version older than
-- min_version refuses to start on the database instead of running on a
-- schema it does not understand. Versions before 2.1.3 do not read this
-- table.
CREATE TABLE tessera_compat (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	min_version TEXT    NOT NULL
);
