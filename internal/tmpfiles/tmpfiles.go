// Package tmpfiles names the temporary files Tessera writes beside its
// database, and removes the ones a crash left behind. The names are hidden
// and distinctive, .tessera-tmp-<kind>-<digits>, so the sweep can never
// match a file an operator put there, such as a downloaded backup named
// tessera-backup-<date>.db.
package tmpfiles

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Kinds of temporary file.
const (
	Backup  = "backup"  // a backup being written for download
	Upload  = "upload"  // a restore being uploaded
	Status  = "status"  // the restore status being replaced
	Journal = "journal" // the restore swap journal being replaced
)

const prefix = ".tessera-tmp-"

// started is when this process began; the sweep leaves anything newer.
var started = time.Now()

// Create is os.CreateTemp in dir for a file of the given kind.
func Create(dir, kind string) (*os.File, error) {
	return os.CreateTemp(dir, prefix+kind+"-*")
}

// sidecars SQLite may leave beside a temporary database (a backup written
// with VACUUM INTO, an upload checked in place).
var sidecars = []string{"", "-journal", "-wal", "-shm"}

// Is reports whether name is exactly a name Create makes, or a SQLite
// sidecar of one: the prefix, a known kind, a dash and digits only.
func Is(name string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	for _, kind := range []string{Backup, Upload, Status, Journal} {
		digits, ok := strings.CutPrefix(rest, kind+"-")
		if !ok {
			continue
		}
		for _, sfx := range sidecars {
			d, ok := strings.CutSuffix(digits, sfx)
			if ok && d != "" && strings.Trim(d, "0123456789") == "" {
				return true
			}
		}
	}
	return false
}

// RemoveLeftovers deletes temporary files in dir that a crash left: only
// regular files (judged by Lstat, so a link is never followed) whose name
// Is matches and that were last changed before this process started. The
// caller holds the data-directory lock, so no other Tessera is writing
// them.
func RemoveLeftovers(dir string, log *slog.Logger) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !Is(e.Name()) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || !fi.ModTime().Before(started) {
			continue
		}
		if err := os.Remove(p); err == nil {
			log.Info("removed a temporary file an interrupted write left", "file", p)
		}
	}
}
