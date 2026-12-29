package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/store/sqlite"
	"github.com/breed007/Tessera/internal/tmpfiles"
)

// A restore swaps files: the live database (with its -wal and -shm) moves
// to .prev, then the staged file moves to the live name. A crash between
// those renames used to leave no live database, and the next start then
// deleted .prev, or made a new empty database. The swap now writes a
// journal before each step, and every start (and `tessera migrate`) reads
// it before it opens anything, rolling the swap forward or back.

// Swap phases, written to the journal before the step they name.
const (
	phaseAside = "aside" // moving the live database and its sidecars to .prev
	phasePlace = "place" // moving the staged file to the live name
	phaseDone  = "done"  // the staged file is live; the outcome still to be recorded
)

// swapJournal is the restore swap's journal, <db>.restore-journal.
type swapJournal struct {
	Phase    string    `json:"phase"`
	At       time.Time `json:"at"`
	Live     bool      `json:"live"` // a live database was there to set aside
	Attempts int       `json:"attempts"`
	Repaired int       `json:"repaired"`
}

func journalPath(db string) string { return db + ".restore-journal" }

// swapCrash, when set by a test, is called at each named point of the
// swap; true stops the swap there as a crash would, leaving the files as
// they are, with no cleanup.
var swapCrash func(point string) bool

func crashAt(point string) bool { return swapCrash != nil && swapCrash(point) }

// writeJournal records the phase durably: the file is written, synced and
// renamed into place, and the directory is synced, before the step runs.
func writeJournal(db string, j swapJournal) error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	dir := filepath.Dir(db)
	tmp, err := tmpfiles.Create(dir, tmpfiles.Journal)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), journalPath(db)); err != nil {
		return err
	}
	return syncDir(dir)
}

// readJournal is the swap journal, if one is there. One that cannot be
// read is reported as an error: guessing the phase could pick the wrong
// direction.
func readJournal(db string) (swapJournal, bool, error) {
	b, err := os.ReadFile(journalPath(db))
	if errors.Is(err, fs.ErrNotExist) {
		return swapJournal{}, false, nil
	}
	if err != nil {
		return swapJournal{}, false, err
	}
	var j swapJournal
	if err := json.Unmarshal(b, &j); err != nil || j.Phase == "" {
		// Guessing the phase could pick the wrong direction, and retrying
		// reads the same bytes: refuse, and say what to look at.
		return swapJournal{}, false, Refused(fmt.Errorf("restore journal %s is damaged; compare %s and %s.prev, keep the one with your data as %s, then delete the journal",
			journalPath(db), db, db, db))
	}
	return j, true, nil
}

func clearJournal(db string) error {
	if err := os.Remove(journalPath(db)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return syncDir(filepath.Dir(db))
}

// syncDir makes the renames in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}

// renameSynced renames and syncs the directory.
func renameSynced(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	return syncDir(filepath.Dir(to))
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// moveAside renames path to <db>.orphan-<time><suffix> instead of deleting
// it: a -wal can hold the last committed changes of a database, so one
// that belongs to nothing is kept for the operator to look at.
func moveAside(db, path, sfx string, log *slog.Logger) error {
	to := fmt.Sprintf("%s.orphan-%s%s", db, time.Now().UTC().Format("20060102T150405.000000000"), sfx)
	if err := renameSynced(path, to); err != nil {
		return err
	}
	log.Warn("restore: moved a file that belongs to no database aside", "from", path, "to", to)
	return nil
}

// moveStraySidecars moves aside any -wal or -shm at db's name.
func moveStraySidecars(db string, log *slog.Logger) error {
	for _, sfx := range walSidecars {
		if exists(db + sfx) {
			if err := moveAside(db, db+sfx, sfx, log); err != nil {
				return err
			}
		}
	}
	return nil
}

// rollBack puts .prev and its sidecars back under the live name. The swap
// moves the main file first, then each sidecar, so a sidecar still at the
// live name with none at .prev belongs to the file coming back and stays.
// A file found at the live name is not the one set aside: it and its
// sidecars are moved aside, never deleted.
func rollBack(db string, log *slog.Logger) error {
	prev := db + ".prev"
	if exists(db) {
		if err := moveAside(db, db, "", log); err != nil {
			return err
		}
		if err := moveStraySidecars(db, log); err != nil {
			return err
		}
	}
	for _, sfx := range walSidecars {
		if exists(prev+sfx) && exists(db+sfx) {
			if err := moveAside(db, db+sfx, sfx, log); err != nil {
				return err
			}
		}
	}
	for _, sfx := range append([]string{""}, walSidecars...) {
		if exists(prev + sfx) {
			if err := renameSynced(prev+sfx, db+sfx); err != nil {
				return err
			}
		}
	}
	return nil
}

// recoverSwap finishes or undoes a restore swap a crash interrupted, and
// clears what an interrupted upload or backup left behind. It runs under
// the data-directory lock, before the database is opened. It returns the
// outcome it recorded when it completed a swap, or nil.
func recoverSwap(db string, log *slog.Logger) (*restorestatus.Status, error) {
	removeStaleTemps(filepath.Dir(db), log)
	j, ok, err := readJournal(db)
	if err != nil {
		return nil, err
	}
	if !ok {
		return recoverWithoutJournal(db, log)
	}
	switch j.Phase {
	case phaseAside, phasePlace:
		if j.Phase == phasePlace && exists(db) && !exists(db+".restore") {
			// The staged file was moved into place; only the journal
			// was behind.
			return finishSwap(db, j, log)
		}
		// The staged file was not placed. Undo: what was live goes back
		// under its own name, and the staged file is tried again. With the
		// live file still in place nothing had moved yet (the main file
		// moves first).
		if !exists(db) || j.Phase == phasePlace {
			if err := rollBack(db, log); err != nil {
				return nil, err
			}
		}
		log.Warn("restore: an interrupted restore was undone; the staged file is tried again", "phase", j.Phase)
		return nil, clearJournal(db)
	case phaseDone:
		return finishSwap(db, j, log)
	}
	return nil, Refused(fmt.Errorf("restore journal %s has an unknown phase %q; compare %s and %s.prev, keep the one with your data as %s, then delete the journal",
		journalPath(db), j.Phase, db, db, db))
}

// recoverWithoutJournal handles what a build without the journal (2.1.3
// before it was added) could leave. Only evidence of an interrupted
// restore, a staged file or a status that says one was staged, puts .prev
// back: an operator who deleted tessera.db on purpose must not get the
// replaced data back unasked (checkLiveDatabase then refuses and gives the
// choice). A restore that was applied but never recorded is recorded.
func recoverWithoutJournal(db string, log *slog.Logger) (*restorestatus.Status, error) {
	prev := db + ".prev"
	saved, haveStatus := restorestatus.Read(db)
	staged := haveStatus && saved.Outcome == restorestatus.Staged
	switch {
	case !exists(db) && exists(prev) && (exists(db+".restore") || staged):
		log.Warn("restore: an interrupted restore left the live database as .prev; putting it back", "file", prev)
		return nil, rollBack(db, log)
	case exists(db) && staged && !exists(db+".restore") && exists(prev) && modifiedAfter(prev, saved.At):
		// The live database was set aside after the upload and the staged
		// file is gone: the swap ran, and only the record of it is missing.
		st := restorestatus.Status{At: time.Now().UTC(), Outcome: restorestatus.Restored, Previous: prev, Unrecorded: true}
		if err := restorestatus.Write(db, st); err != nil {
			st.Unsaved = true
			log.Warn("restore: could not save the outcome; Settings shows it until the next start", "err", err)
		}
		log.Warn("restore: a restore was applied but its result was not recorded; recorded it now", "file", db)
		return &st, nil
	case !exists(db) && !exists(prev) && haveStatus && !exists(db+".restore"):
		// A fresh database is about to be created: a status about the one
		// that was here would describe data that is gone.
		if err := os.Remove(restorestatus.Path(db)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return nil, nil
}

// modifiedAfter reports whether path was last changed after t.
func modifiedAfter(path string, t time.Time) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.ModTime().After(t)
}

// finishSwap records a swap that completed and clears its journal.
func finishSwap(db string, j swapJournal, log *slog.Logger) (*restorestatus.Status, error) {
	checkpointPrev(db, log)
	st := restorestatus.Status{At: time.Now().UTC(), Outcome: restorestatus.Restored, Attempts: j.Attempts, Repaired: j.Repaired}
	if j.Live {
		st.Previous = db + ".prev"
	}
	if err := restorestatus.Write(db, st); err != nil {
		st.Unsaved = true
		log.Warn("restore: could not save the outcome; Settings shows it until the next start", "err", err)
	}
	log.Warn("restore: completed a restore that was interrupted after the swap", "file", db)
	return &st, clearJournal(db)
}

// removeStaleTemps deletes Tessera's own temporary files a crash left
// half written (tmpfiles.RemoveLeftovers): never a file of any other name,
// such as a downloaded backup an operator copied into the directory.
func removeStaleTemps(dir string, log *slog.Logger) {
	tmpfiles.RemoveLeftovers(dir, log)
}

// errNoLiveDatabase stops a start that would otherwise create a new, empty
// database while the real data sits in .prev or a restore is half done.
var errNoLiveDatabase = errors.New("the database file is missing")

// checkLiveDatabase refuses to go on with no live database when .prev or
// a restore journal is there: opening would create an empty database, and
// the next restore would then delete .prev.
func checkLiveDatabase(db string) error {
	if exists(db) {
		return nil
	}
	if exists(journalPath(db)) {
		return Refused(fmt.Errorf("%w (%s) but the restore journal %s is still there; "+
			"see \"Recovering a damaged database\" in the README", errNoLiveDatabase, db, journalPath(db)))
	}
	if exists(db + ".prev") {
		return Refused(fmt.Errorf("%w (%s) but %s, the database the last restore replaced, is there, and no restore was interrupted. "+
			"Tessera will not choose for you: to go back to that data, move %s to %s (and %s-wal to %s-wal if it exists); "+
			"to start with an empty database, move %s and its -wal and -shm out of %s. Then start Tessera",
			errNoLiveDatabase, db, db+".prev", db+".prev", db, db+".prev", db, db+".prev", filepath.Dir(db)))
	}
	return nil
}

// checkpointPrev folds .prev's log into it, so it is one self-contained
// file to put back by hand. A file that is not SQLite, or one SQLite
// refuses, is left exactly as it was, with its sidecars beside it.
func checkpointPrev(db string, log *slog.Logger) {
	prev := db + ".prev"
	if exists(prev+"-wal") && sqlite.HasHeader(prev) {
		if err := sqlite.Checkpoint(context.Background(), prev); err != nil {
			log.Warn("restore: could not fold the replaced database's -wal into it; it stays beside it", "file", prev, "err", err)
		}
	}
}
