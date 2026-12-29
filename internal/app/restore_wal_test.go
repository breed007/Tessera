package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// crashedDB leaves at path a database of base observations whose last
// extra observations are only in its -wal, as a crash leaves it.
func crashedDB(t *testing.T, path string, base, extra int) {
	t.Helper()
	ctx := context.Background()
	src := filepath.Join(t.TempDir(), "src.db")
	tesseraDB(t, src, base)
	st, err := sqlite.Open(src + "?_pragma=wal_autocheckpoint(0)")
	if err != nil {
		t.Fatal(err)
	}
	sink := observation.NewSink("test", st)
	for i := range extra {
		if _, err := sink.Record(ctx, observation.SourceManual, observation.SubjectIPv4,
			"192.0.2.9", observation.AttrOSGuess, "BSD", 10+i); err != nil {
			t.Fatal(err)
		}
	}
	// Copy while it is open: the extra rows are in the -wal, not the file.
	for _, sfx := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(src + sfx)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+sfx, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	if fi, err := os.Stat(path + "-wal"); err != nil || fi.Size() == 0 {
		t.Fatalf("no write-ahead log to test with: %v", err)
	}
}

func noFile(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("%s left behind", path)
	}
}

// The live database's -wal must not be replayed onto the restored file,
// and its committed changes stay with it in .prev.
func TestRestoreSwapLeavesNoOldWAL(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	crashedDB(t, dsn, 3, 4)
	tesseraDB(t, dsn+".restore", 5)

	st := applyPendingRestore(dsn, quiet)
	if st == nil || st.Outcome != restorestatus.Restored {
		t.Fatalf("outcome %+v", st)
	}
	noFile(t, dsn+"-wal")
	if got := observationCount(t, dsn); got != 5 {
		t.Errorf("restored database has %d observations, want the backup's 5 (an old -wal was replayed)", got)
	}
	// Checkpointed before it was set aside: one self-contained file.
	noFile(t, dsn+".prev-wal")
	noFile(t, dsn+".prev-shm")
	if got := observationCount(t, dsn+".prev"); got != 7 {
		t.Errorf(".prev has %d observations, want 7 with the ones that were only in its -wal", got)
	}
}

// Sidecars with no database file are not replayed onto the restore.
func TestRestoreSwapIgnoresAnOrphanedWAL(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	crashedDB(t, dsn, 3, 4)
	if err := os.Remove(dsn); err != nil {
		t.Fatal(err)
	}
	tesseraDB(t, dsn+".restore", 5)
	applyPendingRestore(dsn, quiet)
	noFile(t, dsn+"-wal")
	if got := observationCount(t, dsn); got != 5 {
		t.Errorf("restored database has %d observations, want 5", got)
	}
}

// A live file SQLite cannot checkpoint (here not a database at all) keeps
// its -wal: it moves to .prev with it, and the restore goes in alone.
func TestRestoreSwapMovesAnUncheckpointedWAL(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	for _, f := range []string{dsn, dsn + "-wal"} {
		if err := os.WriteFile(f, []byte("synthetic damaged contents, not SQLite at all......"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tesseraDB(t, dsn+".restore", 5)
	st := applyPendingRestore(dsn, quiet)
	if st == nil || st.Outcome != restorestatus.Restored {
		t.Fatalf("outcome %+v", st)
	}
	noFile(t, dsn+"-wal")
	if _, err := os.Stat(dsn + ".prev-wal"); err != nil {
		t.Errorf("the damaged file's -wal did not move with it: %v", err)
	}
	if got := observationCount(t, dsn); got != 5 {
		t.Errorf("restored database has %d observations, want 5", got)
	}
}

// When the status cannot be written, the start still returns what it did,
// marked unsaved, for the API to serve.
func TestRestoreOutcomeUnsaved(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 3)
	tesseraDB(t, dsn+".restore", 5)
	// A directory where the status file goes: the rename onto it fails.
	if err := os.MkdirAll(filepath.Join(restorestatus.Path(dsn), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	st := applyPendingRestore(dsn, quiet)
	if st == nil || st.Outcome != restorestatus.Restored || !st.Unsaved {
		t.Fatalf("outcome %+v, want restored and unsaved", st)
	}
	if got := observationCount(t, dsn); got != 5 {
		t.Errorf("live database has %d observations, want 5", got)
	}
}
