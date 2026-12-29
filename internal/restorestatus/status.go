// Package restorestatus keeps the outcome of the last restore attempt in a
// small file beside the database, so it survives the restart the restore
// needs and Settings can show it afterward.
package restorestatus

import (
	"encoding/json"
	"github.com/breed007/Tessera/internal/tmpfiles"
	"os"
	"path/filepath"
	"time"
)

// Outcomes of a restore attempt.
const (
	Staged    = "staged"     // uploaded; applied at the next start
	Restored  = "restored"   // the backup is now the live database
	WillRetry = "will_retry" // a cause that can clear up; the staged file is kept and tried again at the next start
	Rejected  = "rejected"   // a cause no retry fixes; the staged file was deleted
	Canceled  = "canceled"   // an administrator canceled a pending restore
)

// Status is the last restore attempt. It holds no secrets: Message and
// Next are written by Tessera, Detail is the error text, which names files
// and SQLite's reason but no credentials.
type Status struct {
	At         time.Time `json:"at"`
	Outcome    string    `json:"outcome"`
	Reason     string    `json:"reason,omitempty"` // disk_full, read_only, busy, io, permissions, damaged, not_a_database, newer, foreign_schema, broken_references, not_tessera, migration, other
	Message    string    `json:"message,omitempty"`
	Next       string    `json:"next,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	Attempts   int       `json:"attempts,omitempty"`   // starts that have tried this staged file
	Repaired   int       `json:"repaired,omitempty"`   // rows migration 0034 repaired in the backup
	Previous   string    `json:"previous,omitempty"`   // where the replaced database was kept
	Unsaved    bool      `json:"unsaved,omitempty"`    // this start could not write the status file; the API serves it from memory
	Superseded bool      `json:"superseded,omitempty"` // set by the API, never saved: the replaced copy has gone since, so the live data may no longer be the backup's
	Unrecorded bool      `json:"unrecorded,omitempty"` // applied by a start that stopped before recording it; At is when it was noticed
}

// Path is the status file for the database file db.
func Path(db string) string { return db + ".restore-status.json" }

// Write replaces the status file, readable by the service user only. It is
// written to a temporary file and renamed, so a reader never sees half of
// it.
func Write(db string, s Status) error {
	s.Unsaved = false
	s.Superseded = false
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := tmpfiles.Create(filepath.Dir(db), tmpfiles.Status)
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
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), Path(db))
}

// Read is the last status, if there is one that can be read.
func Read(db string) (Status, bool) {
	b, err := os.ReadFile(Path(db))
	if err != nil {
		return Status{}, false
	}
	var s Status
	if json.Unmarshal(b, &s) != nil || s.Outcome == "" {
		return Status{}, false
	}
	return s, true
}
