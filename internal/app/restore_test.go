package app

import (
	"github.com/breed007/Tessera/internal/restorestatus"

	"context"
	"database/sql"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// tesseraDB creates a migrated database holding n observations.
func tesseraDB(t *testing.T, path string, n int) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	sink := observation.NewSink("test", st)
	for i := range n {
		if _, err := sink.Record(ctx, observation.SourceManual, observation.SubjectIPv4,
			"192.0.2.1", observation.AttrOSGuess, "Linux", 50+i); err != nil {
			t.Fatal(err)
		}
	}
}

func observationCount(t *testing.T, path string) int64 {
	t.Helper()
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	n, err := st.CountObservations(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestRestoreKeepsThePreviousDatabase(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 3)
	tesseraDB(t, dsn+".restore", 5)

	applyPendingRestore(dsn, quiet)

	if got := observationCount(t, dsn); got != 5 {
		t.Errorf("live database has %d observations after restore, want the staged 5", got)
	}
	if got := observationCount(t, dsn+".prev"); got != 3 {
		t.Errorf(".prev has %d observations, want the replaced database's 3", got)
	}
	if _, err := os.Stat(dsn + ".restore"); !os.IsNotExist(err) {
		t.Error("staged file left behind")
	}
}

// Files that are valid SQLite but not a usable Tessera database must never
// replace the live one — previously the first passed validation, the live DB was
// deleted, and startup then failed its first migration in a restart loop.
func TestRestoreRejectsForeignDatabases(t *testing.T) {
	cases := map[string]string{
		"lookalike table": `CREATE TABLE observations (id INTEGER)`,
		"empty database":  `CREATE TABLE unrelated (id INTEGER); DROP TABLE unrelated`,
		"lookalike with history": `CREATE TABLE observations (id INTEGER);
			CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT);
			INSERT INTO schema_migrations (version) VALUES ('9999_from_elsewhere')`,
	}
	for name, ddl := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			dsn := filepath.Join(dir, "tessera.db")
			tesseraDB(t, dsn, 3)

			db, err := sql.Open("sqlite", dsn+".restore")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(ddl); err != nil {
				t.Fatal(err)
			}
			db.Close()

			applyPendingRestore(dsn, quiet)

			if got := observationCount(t, dsn); got != 3 {
				t.Errorf("live database has %d observations, want its original 3", got)
			}
			if _, err := os.Stat(dsn + ".restore"); !os.IsNotExist(err) {
				t.Error("rejected file left staged; it would be retried on every start")
			}
		})
	}
}

func TestRestoreWithNothingStagedIsANoOp(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "tessera.db")
	tesseraDB(t, dsn, 2)
	before, _ := os.Stat(dsn)
	time.Sleep(10 * time.Millisecond)
	applyPendingRestore(dsn, quiet)
	after, _ := os.Stat(dsn)
	if !before.ModTime().Equal(after.ModTime()) {
		t.Error("database touched with nothing staged")
	}
}

// A backup written by a newer build is refused at start and the current
// database is kept: migrating cannot go backward, and this build would read
// tables whose meaning changed.
func TestRestoreRefusesNewerSchema(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 3)
	tesseraDB(t, dsn+".restore", 5)
	db, err := sql.Open("sqlite", dsn+".restore")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES ('0099_from_the_future', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	applyPendingRestore(dsn, quiet)

	if got := observationCount(t, dsn); got != 3 {
		t.Errorf("live database has %d observations, want its original 3", got)
	}
	if _, err := os.Stat(dsn + ".restore"); !os.IsNotExist(err) {
		t.Error("refused file left staged; it would be retried on every start")
	}
	if st, _ := restorestatus.Read(dsn); st.Outcome != restorestatus.Rejected || st.Reason != "newer" {
		t.Errorf("status %+v, want rejected as newer", st)
	}
}

// A plain-path DSN with a query stages and swaps under the file's own name,
// the one the restore endpoint writes, not under the literal DSN.
func TestRestoreWithQueryDSN(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tessera.db")
	dsn := path + "?_pragma=busy_timeout(5000)"
	tesseraDB(t, path, 3)
	tesseraDB(t, path+".restore", 5)

	applyPendingRestore(dsn, quiet)

	if got := observationCount(t, path); got != 5 {
		t.Errorf("live database has %d observations after restore, want the staged 5", got)
	}
	if got := observationCount(t, path+".prev"); got != 3 {
		t.Errorf(".prev has %d observations, want the replaced database's 3", got)
	}
	if _, err := os.Stat(dsn); !os.IsNotExist(err) {
		t.Errorf("file created at the literal DSN (%v)", err)
	}
}
