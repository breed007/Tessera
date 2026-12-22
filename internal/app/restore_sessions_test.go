package app

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// A restore never brings sign-ins with it: a session row in the staged file
// (a hand-edited copy, or any file that still carries one) is gone after the
// swap, so everyone signs in again, including the admin who ran it.
func TestRestoreSignsEveryoneOut(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 1)
	staged := dsn + ".restore"
	tesseraDB(t, staged, 2)
	db, err := sql.Open("sqlite", staged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO sessions (token_hash, user_id, username, role, expires_at)
		VALUES ('synthetic-hash', 1, 'ada', 'admin', '2099-01-01T00:00:00.000Z')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	applyPendingRestore(dsn, quiet)

	if got := observationCount(t, dsn); got != 2 {
		t.Fatalf("restore did not apply (%d observations)", got)
	}
	live, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	var n int
	if err := live.QueryRow(`SELECT COUNT(1) FROM sessions`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("restored database holds %d sessions, want 0", n)
	}
}

// A staged file carrying a trigger is refused at startup and the live
// database stays in place, even if the upload check was somehow skipped.
func TestRestoreRefusesAStagedTrigger(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 1)
	staged := dsn + ".restore"
	tesseraDB(t, staged, 2)
	db, err := sql.Open("sqlite", staged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER t AFTER DELETE ON sessions BEGIN
		INSERT INTO sessions VALUES ('synthetic-hash', 1, 'bob', 'admin', '2099-01-01T00:00:00.000Z'); END`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	applyPendingRestore(dsn, quiet)

	if got := observationCount(t, dsn); got != 1 {
		t.Errorf("live database has %d observations, want the original 1", got)
	}
	live, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer live.Close()
	var n int
	if err := live.QueryRow(`SELECT COUNT(1) FROM sqlite_master WHERE type = 'trigger'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("live database has %d triggers (%v)", n, err)
	}
}
