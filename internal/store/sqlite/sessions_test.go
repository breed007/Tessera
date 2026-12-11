package sqlite

import (
	"context"
	"database/sql"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"testing/fstest"

	"github.com/breed007/Tessera/internal/store"
)

// dbUpTo builds a database with the first n migrations only.
func dbUpTo(t *testing.T, path string, n int) *sql.DB {
	t.Helper()
	all, err := filepath.Glob("migrations/*.up.sql")
	if err != nil || len(all) <= n {
		t.Fatalf("migrations: %v (%d)", err, len(all))
	}
	sort.Strings(all)
	old := fstest.MapFS{}
	for _, p := range all[:n] {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		old[filepath.Base(p)] = &fstest.MapFile{Data: b}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RunMigrations(context.Background(), db, fs.FS(old)); err != nil {
		t.Fatal(err)
	}
	return db
}

// A rename and a reuse of the old name before the upgrade: 0030 matches the
// renamed account's old session to the new account by name, and 0031 ends
// it. Sessions that began after their account was created stay.
func TestUpgradeEndsSessionsOfARenamedAccount(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v0029.db")
	db := dbUpTo(t, path, 29)
	var last string
	if err := db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&last); err != nil || last != "0029_api_token_expiry" {
		t.Fatalf("seed database is at %q (%v), want 0029", last, err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Day 1: otto is created and signs in. Day 2: otto is renamed otis, who
	// signs in again; the old session keeps the name otto. Day 3: a new
	// account takes the name otto and signs in. Day 1 setup: ada is created
	// and signed in within the same second, as first-run setup does.
	exec(`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
		(1, 'otis', 'x', 'admin', '2026-11-01T09:00:00.000Z', '2026-11-02T09:00:00.000Z'),
		(2, 'otto', 'x', 'viewer', '2026-11-03T09:00:00.000Z', '2026-11-03T09:00:00.000Z'),
		(3, 'ada', 'x', 'admin', '2026-11-01T08:00:00.000Z', '2026-11-01T08:00:00.000Z')`)
	exec(`INSERT INTO sessions (token, username, role, expires_at) VALUES
		('renamed-old', 'otto', 'admin', '2026-11-08T10:00:00.000Z'),
		('renamed-new', 'otis', 'admin', '2026-11-09T10:00:00.000Z'),
		('reused', 'otto', 'viewer', '2026-11-10T10:00:00.000Z'),
		('setup', 'ada', 'admin', '2026-11-08T08:00:00.200Z'),
		('orphan', 'nobody', 'viewer', '2026-11-10T10:00:00.000Z')`)
	db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := st.db.QueryContext(ctx, `SELECT token, user_id FROM sessions ORDER BY token`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]int64{}
	for rows.Next() {
		var tok string
		var id int64
		if err := rows.Scan(&tok, &id); err != nil {
			t.Fatal(err)
		}
		got[tok] = id
	}
	want := map[string]int64{"renamed-new": 1, "reused": 2, "setup": 3}
	if len(got) != len(want) {
		t.Errorf("sessions after upgrade = %v, want %v", got, want)
	}
	for tok, id := range want {
		if got[tok] != id {
			t.Errorf("session %s → account %d, want %d (all: %v)", tok, got[tok], id, got)
		}
	}
}
