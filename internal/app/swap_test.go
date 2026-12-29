package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// swapPoints are every point the swap can be stopped at, in order.
var swapPoints = []string{"aside", "live-moved", "moved-wal", "moved-shm", "place", "placed", "done"}

// crashSwapAt makes the next swap stop at point as a crash would.
func crashSwapAt(t *testing.T, point string) {
	t.Helper()
	swapCrash = func(p string) bool { return p == point }
	t.Cleanup(func() { swapCrash = nil })
}

// start does what a start does before it opens the database.
func start(t *testing.T, dsn string) *restorestatus.Status {
	t.Helper()
	st, err := prepareDatabase(dsn, quiet)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if r := applyPendingRestore(dsn, quiet); r != nil {
		st = r
	}
	return st
}

// A crash at any point of the swap, then a start, ends with the backup
// live, the replaced data (including what was only in its -wal) in .prev,
// nothing staged, no journal, and the status saying it was restored.
func TestSwapCrashAtEveryPoint(t *testing.T) {
	for _, point := range swapPoints {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			dsn := filepath.Join(dir, "tessera.db")
			crashedDB(t, dsn, 3, 4) // 7 observations, 4 of them only in the -wal
			tesseraDB(t, dsn+".restore", 5)
			if err := restorestatus.Write(dsn, restorestatus.Status{At: time.Now().UTC(), Outcome: restorestatus.Staged}); err != nil {
				t.Fatal(err)
			}

			crashSwapAt(t, point)
			if st := applyPendingRestore(dsn, quiet); st != nil {
				t.Fatalf("the crash did not stop the swap: %+v", st)
			}
			swapCrash = nil

			st := start(t, dsn)
			if st == nil || st.Outcome != restorestatus.Restored {
				t.Fatalf("outcome after the start: %+v", st)
			}
			if got := observationCount(t, dsn); got != 5 {
				t.Errorf("live database has %d observations, want the backup's 5", got)
			}
			if got := observationCount(t, dsn+".prev"); got != 7 {
				t.Errorf(".prev has %d observations, want the replaced 7", got)
			}
			if saved, _ := restorestatus.Read(dsn); saved.Outcome != restorestatus.Restored {
				t.Errorf("saved status %+v", saved)
			}
			for _, f := range []string{dsn + ".restore", journalPath(dsn), dsn + "-wal"} {
				noFile(t, f)
			}
			if orphans, _ := filepath.Glob(dsn + ".orphan-*"); len(orphans) > 0 {
				t.Errorf("files moved aside in a clean recovery: %v", orphans)
			}
		})
	}
}

// s2t: a crash after the live file was set aside, then a start whose
// restore fails for a cause that can clear up. The start comes up on the
// live data with its -wal, never on a new empty database, .prev is never
// deleted, and a later start applies the restore.
func TestSwapCrashThenTemporaryFailure(t *testing.T) {
	for _, point := range []string{"live-moved", "moved-wal", "place"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			dsn := filepath.Join(dir, "tessera.db")
			crashedDB(t, dsn, 3, 4)
			tesseraDB(t, dsn+".restore", 5)
			crashSwapAt(t, point)
			applyPendingRestore(dsn, quiet)
			swapCrash = nil

			freed := failStaged(t, fmt.Errorf("x: %w", sqliteCode(sqlite.CodeFull)))
			st := start(t, dsn)
			if st == nil || st.Outcome != restorestatus.WillRetry {
				t.Fatalf("outcome %+v, want will_retry", st)
			}
			if got := observationCount(t, dsn); got != 7 {
				t.Fatalf("the start came up on %d observations, want the live 7", got)
			}
			if !staged(dsn) {
				t.Fatal("staged file lost")
			}
			freed()
			if st := start(t, dsn); st == nil || st.Outcome != restorestatus.Restored {
				t.Fatalf("outcome %+v", st)
			}
			if got := observationCount(t, dsn); got != 5 {
				t.Errorf("live has %d, want 5", got)
			}
			if got := observationCount(t, dsn+".prev"); got != 7 {
				t.Errorf(".prev has %d, want 7", got)
			}
		})
	}
}

// An older build that crashed between its renames left .prev and the
// live -wal with no live database and no journal. The start puts the live
// data back together instead of deleting .prev.
func TestSwapCrashFromAnOlderBuild(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	crashedDB(t, dsn, 3, 4)
	tesseraDB(t, dsn+".restore", 5)
	if err := os.Rename(dsn, dsn+".prev"); err != nil {
		t.Fatal(err)
	}
	if st := start(t, dsn); st == nil || st.Outcome != restorestatus.Restored {
		t.Fatalf("outcome %+v", st)
	}
	if got := observationCount(t, dsn+".prev"); got != 7 {
		t.Errorf(".prev has %d observations, want 7 with its -wal", got)
	}
	if got := observationCount(t, dsn); got != 5 {
		t.Errorf("live has %d, want 5", got)
	}
}

// A file found at the live name during a rollback is not the one set
// aside: it is moved aside, never deleted.
func TestSwapRollbackKeepsAStrangerAside(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 3)
	tesseraDB(t, dsn+".restore", 5)
	crashSwapAt(t, "place")
	applyPendingRestore(dsn, quiet)
	swapCrash = nil
	tesseraDB(t, dsn, 1) // something created a database at the live name
	start(t, dsn)
	orphans, _ := filepath.Glob(dsn + ".orphan-*")
	if len(orphans) == 0 {
		t.Fatal("the stranger was not kept")
	}
	if got := observationCount(t, dsn+".prev"); got != 3 {
		t.Errorf(".prev has %d, want the original 3", got)
	}
}

// With no live database, a start does not create an empty one while .prev
// or a journal holds the data; it refuses with exit 78 and says what to do.
func TestNoEmptyDatabaseOverPrev(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn+".prev", 3)
	err := checkLiveDatabase(dsn)
	if !errors.Is(err, ErrConfig) || !errors.Is(err, errNoLiveDatabase) || !strings.Contains(err.Error(), "to go back to that data, move "+dsn+".prev to "+dsn) || !strings.Contains(err.Error(), "to start with an empty database") {
		t.Errorf("checkLiveDatabase → %v", err)
	}
	if exists(dsn) {
		t.Error("a database was created")
	}
	// A damaged journal is refused too, not guessed at.
	tesseraDB(t, dsn, 1)
	if err := os.WriteFile(journalPath(dsn), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareDatabase(dsn, quiet); !errors.Is(err, ErrConfig) {
		t.Errorf("damaged journal → %v, want a refusal", err)
	}
}

// Uploads and backups a crash left half written are removed at the start,
// and nothing an operator put in the directory is, whatever its name.
func TestStartRemovesStaleTemps(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 1)
	old := time.Now().Add(-time.Hour)
	put := func(name string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stale := []string{put(".tessera-tmp-upload-123"), put(".tessera-tmp-backup-456"), put(".tessera-tmp-backup-456-journal"),
		put("tessera-restore-123.upload")} // a 2.1.2 partial upload
	mine := []string{
		put("tessera-backup-2026-12-29-0100.db"), // the name a download gets
		put("tessera-backup-123.db"),
		put("tessera-backup-pre-upgrade.db"),
		put("tessera-restore-mine.upload"),
		put("tessera-restore-123.upload.bak"),
	}
	start(t, dsn)
	for _, f := range stale {
		noFile(t, f)
	}
	for _, f := range mine {
		if !exists(f) {
			t.Errorf("%s was deleted", filepath.Base(f))
		}
	}
}

// An operator who deletes tessera.db on purpose, with no restore
// interrupted, does not get .prev back unasked: the start refuses with the
// choice. Moving .prev aside then starts fresh, and the old status, which
// described data that is gone, is cleared.
func TestDeletedDatabaseIsNotSilentlyReplaced(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 3)
	tesseraDB(t, dsn+".restore", 5)
	start(t, dsn) // a completed restore: live 5, .prev 3, status restored
	if err := os.Remove(dsn); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareDatabase(dsn, quiet); !errors.Is(err, ErrConfig) || !errors.Is(err, errNoLiveDatabase) {
		t.Fatalf("start after a deliberate delete → %v, want a refusal", err)
	}
	if exists(dsn) || observationCount(t, dsn+".prev") != 3 {
		t.Fatal(".prev was put back or changed")
	}
	if err := os.Rename(dsn+".prev", filepath.Join(dir, "kept.db")); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareDatabase(dsn, quiet); err != nil {
		t.Fatalf("fresh start → %v", err)
	}
	if _, ok := restorestatus.Read(dsn); ok {
		t.Error("the status of the deleted database is still reported")
	}
}

// A restore an older 2.1.3 build applied without recording it (status
// still "staged", the staged file gone, .prev written after the upload) is
// reported as applied, marked as noticed afterward.
func TestAppliedButUnrecordedRestore(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 5)
	tesseraDB(t, dsn+".prev", 3)
	uploaded := time.Now().Add(-time.Hour).UTC()
	if err := restorestatus.Write(dsn, restorestatus.Status{At: uploaded, Outcome: restorestatus.Staged}); err != nil {
		t.Fatal(err)
	}
	st := start(t, dsn)
	if st == nil || st.Outcome != restorestatus.Restored || !st.Unrecorded || st.Previous != dsn+".prev" {
		t.Fatalf("outcome %+v", st)
	}
	if saved, _ := restorestatus.Read(dsn); !saved.Unrecorded {
		t.Errorf("saved %+v", saved)
	}
	// A .prev older than the upload is not evidence: nothing is claimed.
	dir = t.TempDir()
	dsn = filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 5)
	tesseraDB(t, dsn+".prev", 3)
	ago := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(dsn+".prev", ago, ago); err != nil {
		t.Fatal(err)
	}
	if err := restorestatus.Write(dsn, restorestatus.Status{At: uploaded, Outcome: restorestatus.Staged}); err != nil {
		t.Fatal(err)
	}
	if st := start(t, dsn); st != nil {
		t.Errorf("outcome %+v, want none", st)
	}
}
