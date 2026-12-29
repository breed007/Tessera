package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// failStaged makes the staged-file check fail with err until the returned
// function is called.
func failStaged(t *testing.T, err error) (restore func()) {
	t.Helper()
	orig := checkStaged
	checkStaged = func(string, *slog.Logger) (int, error) { return 0, err }
	restore = func() { checkStaged = orig }
	t.Cleanup(restore)
	return restore
}

func readStatus(t *testing.T, dsn string) restorestatus.Status {
	t.Helper()
	st, ok := restorestatus.Read(dsn)
	if !ok {
		t.Fatal("no restore status recorded")
	}
	return st
}

func staged(dsn string) bool {
	_, err := os.Stat(dsn + ".restore")
	return err == nil
}

// A full disk is not the backup's fault: the staged file is kept, the
// status says why and what to do, and once space is freed the next start
// applies it. Every start in between comes up on the live database.
func TestRestoreFullDiskKeepsTheFileAndRetries(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 3)
	tesseraDB(t, dsn+".restore", 5)

	full := fmt.Errorf("migrating the staged database: store: apply migration 0034: %w", sqliteCode(sqlite.CodeFull))
	freed := failStaged(t, full)
	for attempt := 1; attempt <= 2; attempt++ {
		applyPendingRestore(dsn, quiet)
		if !staged(dsn) {
			t.Fatalf("attempt %d: staged file deleted for a full disk", attempt)
		}
		if got := observationCount(t, dsn); got != 3 {
			t.Fatalf("attempt %d: live database changed (%d observations)", attempt, got)
		}
		st := readStatus(t, dsn)
		if st.Outcome != restorestatus.WillRetry || st.Reason != "disk_full" || st.Attempts != attempt {
			t.Fatalf("attempt %d: status %+v", attempt, st)
		}
		if !strings.Contains(st.Message, "disk space") || !strings.Contains(st.Next, "Free space") {
			t.Errorf("attempt %d: wording %q / %q", attempt, st.Message, st.Next)
		}
		if strings.Contains(st.Message, "schema") {
			t.Errorf("a full disk reported as a schema problem: %q", st.Message)
		}
	}

	freed()
	applyPendingRestore(dsn, quiet)
	if got := observationCount(t, dsn); got != 5 {
		t.Fatalf("after space was freed the live database has %d observations, want the backup's 5", got)
	}
	st := readStatus(t, dsn)
	if st.Outcome != restorestatus.Restored || st.Attempts != 3 || st.Previous != dsn+".prev" {
		t.Errorf("status after the retry: %+v", st)
	}
	if staged(dsn) {
		t.Error("staged file left behind after the restore")
	}
}

// A real temporary failure, not an injected one: a data directory the
// service cannot write. The restore is kept and applied once it can.
func TestRestoreUnwritableDirectoryKeepsTheFile(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the test user cannot write")
	}
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 3)
	tesseraDB(t, dsn+".restore", 5)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	applyPendingRestore(dsn, quiet)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if !staged(dsn) {
		t.Fatal("staged file deleted for an unwritable directory")
	}
	if got := observationCount(t, dsn); got != 3 {
		t.Fatalf("live database changed (%d observations)", got)
	}
	// The status could not be written either (the same directory), which
	// must not stop anything; the next start reports and applies it.
	applyPendingRestore(dsn, quiet)
	if got := observationCount(t, dsn); got != 5 {
		t.Fatalf("live database has %d observations, want the backup's 5", got)
	}
	if st := readStatus(t, dsn); st.Outcome != restorestatus.Restored {
		t.Errorf("status %+v", st)
	}
}

// A cause in the file itself is final: the staged file is deleted and the
// status says so, by cause.
func TestRestorePermanentFailureDeletesTheFile(t *testing.T) {
	cases := []struct {
		err    error
		reason string
		word   string
	}{
		{fmt.Errorf("checking the staged database: %w", sqlite.ErrDamaged), "damaged", "damaged"},
		{fmt.Errorf("checking the staged database: %w", sqlite.ErrNewerSchema), "newer", "newer version"},
		{fmt.Errorf("checking the staged database: %w", sqlite.ErrBrokenReferences), "broken_references", "refer to rows"},
		{fmt.Errorf("x: %w", sqliteCode(sqlite.CodeCorrupt)), "damaged", "damaged"},
		{fmt.Errorf("x: %w", sqliteCode(sqlite.CodeNotADB)), "not_a_database", "not a SQLite database"},
		{fmt.Errorf("migrating the staged database: %w", sqliteCode(1)), "migration", "brought up to date"},
	}
	for _, c := range cases {
		t.Run(c.reason, func(t *testing.T) {
			dir := t.TempDir()
			dsn := filepath.Join(dir, "tessera.db")
			tesseraDB(t, dsn, 3)
			tesseraDB(t, dsn+".restore", 5)
			failStaged(t, c.err)
			applyPendingRestore(dsn, quiet)
			if staged(dsn) {
				t.Fatal("staged file kept for a permanent cause")
			}
			if got := observationCount(t, dsn); got != 3 {
				t.Fatalf("live database changed (%d observations)", got)
			}
			st := readStatus(t, dsn)
			if st.Outcome != restorestatus.Rejected || st.Reason != c.reason || !strings.Contains(st.Message, c.word) {
				t.Errorf("status %+v", st)
			}
		})
	}
}

// Success is reported too, with the rows the repair removed and where the
// replaced data went.
func TestRestoreStatusOnSuccess(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 1)
	orphanedDB(t, dsn+".restore")
	applyPendingRestore(dsn, quiet)
	st := readStatus(t, dsn)
	if st.Outcome != restorestatus.Restored || st.Repaired == 0 || st.Previous != dsn+".prev" || st.Detail != "" {
		t.Errorf("status %+v", st)
	}
	fi, err := os.Stat(restorestatus.Path(dsn))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("status file mode %v, want 0600", fi.Mode().Perm())
	}
}

// A damaged live database refuses to start (exit 78) and says how to
// recover, naming the copy a restore left beside it.
func TestDamagedDatabaseSaysWhatToDo(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	if err := os.WriteFile(dsn+".prev", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{sqlite.CodeCorrupt, sqlite.CodeNotADB} {
		err := storeFailed("migrate", dsn, fmt.Errorf("store: %w", sqliteCode(code)))
		if !errors.Is(err, ErrConfig) {
			t.Errorf("code %d: not a refusal: %v", code, err)
		}
		msg := err.Error()
		for _, want := range []string{"Next step", "stop Tessera", dsn + "-wal and " + dsn + "-shm aside together", "with no other -wal or -shm beside it",
			dsn + ".prev", "move its -wal", "Settings → Backup and restore", "Recovering a damaged database"} {
			if !strings.Contains(msg, want) {
				t.Errorf("code %d: %q missing from %q", code, want, msg)
			}
		}
	}
	if msg := storeFailed("migrate", dsn, sqliteCode(sqlite.CodeFull)).Error(); strings.Contains(msg, "Next step") {
		t.Errorf("a full disk given the damaged-database advice: %q", msg)
	}

	// And for real: a file that is not a database at all.
	cfg := daemonConfig(t.TempDir(), "127.0.0.1:0")
	if err := os.WriteFile(cfg.Storage.DSN, []byte(strings.Repeat("not a database ", 64)), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Migrate(context.Background(), cfg, quiet)
	if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "Next step") {
		t.Errorf("migrate on a non-database: %v", err)
	}
}
