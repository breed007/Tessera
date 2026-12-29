package api

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/breed007/Tessera/internal/release"
	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/store/sqlite"
	"github.com/breed007/Tessera/internal/tmpfiles"
)

// sqliteMagic is the 16-byte header every SQLite database file starts with.
const sqliteMagic = "SQLite format 3\x00"

// maxRestoreBytes caps an uploaded restore file (defensive; a homelab DB is well
// under this).
const maxRestoreBytes = 2 << 30 // 2 GiB

// handleAudit returns the recent audit trail (who changed what). Admin-only.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	limit := 200
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	entries, err := s.accounts.ListAudit(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// handleBackup streams a consistent snapshot of the database as a download.
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.dsn == "" {
		writeErr(w, http.StatusServiceUnavailable, "backup unavailable (no database path)")
		return
	}
	// A unique temp path so concurrent backups don't clobber each other.
	tf, err := tmpfiles.Create(filepath.Dir(s.dsn), tmpfiles.Backup)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmp := tf.Name()
	tf.Close()
	_ = os.Remove(tmp) // VACUUM INTO needs the destination not to exist
	defer os.Remove(tmp)
	if err := s.store.Backup(r.Context(), tmp); err != nil {
		writeErr(w, http.StatusInternalServerError, "backup failed: "+err.Error())
		return
	}
	f, err := os.Open(tmp)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer f.Close()
	name := "tessera-backup-" + time.Now().UTC().Format("2006-01-02-1504") + ".db"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = io.Copy(w, f)
}

// handleRestore stages an uploaded database to be swapped in on the next start,
// then triggers a restart. The file is sanity-checked for the SQLite header here;
// the app fully validates it (opens + checks the schema) before swapping.
func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.dsn == "" {
		writeErr(w, http.StatusServiceUnavailable, "restore unavailable (no database path)")
		return
	}
	dir := filepath.Dir(s.dsn)
	// Refuse what cannot work before reading a byte: a declared size over
	// the limit, or one this disk has no room to save and then apply.
	// MaxBytesReader below still caps a body that declares no size.
	if r.ContentLength > maxRestoreBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, tooLargeWords())
		return
	}
	if size := r.ContentLength; size > 0 {
		if free, ok := freeSpace(dir); ok && free < restoreNeeds(size) {
			s.log.Warn("restore refused: not enough disk space", "bytes", size, "free", free)
			writeErr(w, http.StatusInsufficientStorage, uploadSpaceWords(dir, size, free, true))
			return
		}
	}
	// Stream to disk beside the database: buffering a multi-gigabyte upload in
	// memory would get the process killed on a small host.
	tf, err := tmpfiles.Create(dir, tmpfiles.Upload)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmp := tf.Name()
	defer os.Remove(tmp) // no-op once renamed into place
	n, err := io.Copy(tf, http.MaxBytesReader(w, r.Body, maxRestoreBytes))
	if cerr := tf.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		switch {
		case errors.As(err, &tooBig):
			writeErr(w, http.StatusRequestEntityTooLarge, tooLargeWords())
		case errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT):
			s.log.Warn("restore refused: the disk is full", "err", err)
			free, known := freeSpace(dir)
			writeErr(w, http.StatusInsufficientStorage, uploadSpaceWords(dir, max(r.ContentLength, n), free+n, known))
		default:
			writeErr(w, http.StatusBadRequest, "the upload could not be read. Nothing was changed")
		}
		return
	}
	// Saved, so the size is known now even for a body that declared none:
	// the restart needs about as much again to apply it.
	if free, ok := freeSpace(dir); ok && free < restorestatus.NeedFor(n) {
		s.log.Warn("restore refused: not enough disk space to apply it", "bytes", n, "free", free)
		writeErr(w, http.StatusInsufficientStorage, uploadSpaceWords(dir, n, free+n, true))
		return
	}
	if !hasSQLiteHeader(tmp) {
		writeErr(w, http.StatusBadRequest, "not a SQLite database file")
		return
	}
	// Refuse a file this build cannot take over now, while the operator is
	// looking, rather than at the restart where only the log would say so.
	// The start checks again before swapping (app.validateRestore).
	err = sqlite.CheckRestoreFor(r.Context(), tmp, release.Version)
	var needs *sqlite.NeedsNewerError
	switch {
	case errors.As(err, &needs):
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("this backup needs Tessera %s or later, and this is %s; restore it with %s or a later version. Nothing was changed", needs.Needs, needs.Have, needs.Needs))
		cleanSidecars(tmp)
		return
	case errors.Is(err, sqlite.ErrNewerSchema):
		writeErr(w, http.StatusBadRequest, "this backup was made by a newer version of Tessera; restore it with that version or a later one. Nothing was changed")
		cleanSidecars(tmp)
		return
	case errors.Is(err, sqlite.ErrForeignSchema):
		s.log.Warn("restore refused: the uploaded database has a schema Tessera did not create", "err", err)
		writeErr(w, http.StatusBadRequest, "this backup's database contains tables, triggers or definitions Tessera does not create, so it was refused. Nothing was changed")
		cleanSidecars(tmp)
		return
	case errors.Is(err, sqlite.ErrDamaged):
		writeErr(w, http.StatusBadRequest, "this backup is damaged (it fails SQLite's integrity check). Nothing was changed")
		cleanSidecars(tmp)
		return
	case err != nil:
		cleanSidecars(tmp)
		// A full disk or an unreadable directory is not the file's fault:
		// say what it is rather than calling the backup something it is not.
		if c := restorestatus.ClassifyAt(err, filepath.Dir(s.dsn), restorestatus.NeedFor(n)); !c.Permanent && c.Reason != "other" {
			s.log.Warn("restore refused: the upload could not be checked", "reason", c.Reason, "err", err)
			code := http.StatusServiceUnavailable
			if c.Reason == "disk_full" {
				code = http.StatusInsufficientStorage
			}
			writeErr(w, code, strings.TrimSuffix(c.Message, ".")+". Nothing was changed")
			return
		}
		writeErr(w, http.StatusBadRequest, "this file is not a Tessera backup. Nothing was changed")
		return
	}
	cleanSidecars(tmp)
	if err := os.Rename(tmp, s.dsn+".restore"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := restorestatus.Write(s.dsn, restorestatus.Status{At: time.Now().UTC(), Outcome: restorestatus.Staged}); err != nil {
		s.log.Warn("restore: could not record the staged restore for Settings", "err", err)
	}
	s.log.Warn("database restore staged — restarting to apply", "bytes", n)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarting": true})
	if s.onRestart != nil {
		go s.onRestart()
	}
}

// cleanSidecars removes the WAL files opening a database may leave beside it.
func cleanSidecars(path string) {
	_ = os.Remove(path + "-wal")
	_ = os.Remove(path + "-shm")
}

// hasSQLiteHeader reports whether the file starts with the SQLite magic.
func hasSQLiteHeader(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, len(sqliteMagic))
	if _, err := io.ReadFull(f, head); err != nil {
		return false
	}
	return string(head) == sqliteMagic
}

// restoreStatusView is the last restore attempt as Settings shows it, and
// whether a staged file is still waiting to be applied.
type restoreStatusView struct {
	Status  *restorestatus.Status `json:"status"`
	Pending bool                  `json:"pending"`
}

// handleRestoreStatus reports the outcome of the last restore attempt,
// which the start that applied (or could not apply) it recorded beside the
// database. Admin only: the detail names files in the data directory.
func (s *Server) handleRestoreStatus(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var v restoreStatusView
	if s.dsn != "" {
		if st, ok := restorestatus.Read(s.dsn); ok {
			v.Status = &st
		}
		// This start's own outcome wins over a file that is missing or
		// older, which is what a disk too full to save it leaves behind.
		if mem := s.restoreOutcome; mem != nil && (v.Status == nil || mem.At.After(v.Status.At)) {
			cp := *mem
			v.Status = &cp
		}
		_, err := os.Stat(s.dsn + ".restore")
		v.Pending = err == nil
		// A restore that set the live data aside as .prev, where .prev has
		// since gone, has been superseded: most often someone put .prev
		// back by hand, so the live data is no longer the backup's. Say
		// so rather than describe data that may not be there.
		if v.Status != nil && v.Status.Outcome == restorestatus.Restored && v.Status.Previous != "" {
			switch _, err := lstatPrev(v.Status.Previous); {
			case err == nil:
			case errors.Is(err, fs.ErrNotExist):
				cp := *v.Status
				cp.Previous = ""
				cp.Superseded = true
				v.Status = &cp
			default:
				// Unreadable is not gone: a permission problem or an I/O
				// error says nothing about where the data went. Keep the
				// wording and say so once, naming only the file.
				s.prevStatWarn.Do(func() {
					cause := err
					var pe *fs.PathError
					if errors.As(err, &pe) {
						cause = pe.Err
					}
					s.log.Warn("restore status: could not check the replaced database", "file", filepath.Base(v.Status.Previous), "err", cause)
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, v)
}

// lstatPrev is os.Lstat; tests replace it to fail as an unreadable disk
// does.
var lstatPrev = os.Lstat

// handleRestoreCancel deletes a staged restore that has not been applied,
// such as one kept for another try after a full disk, so the next start
// leaves the live database alone.
func (s *Server) handleRestoreCancel(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if s.dsn == "" {
		writeErr(w, http.StatusServiceUnavailable, "restore unavailable (no database path)")
		return
	}
	staged := s.dsn + ".restore"
	if err := os.Remove(staged); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeErr(w, http.StatusNotFound, "no restore is waiting")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cleanSidecars(staged)
	if err := restorestatus.Write(s.dsn, restorestatus.Status{At: time.Now().UTC(), Outcome: restorestatus.Canceled}); err != nil {
		s.log.Warn("restore: could not record the canceled restore for Settings", "err", err)
	}
	s.log.Warn("staged database restore canceled")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// freeSpace is restorestatus.Free; tests replace it to fake a small disk.
var freeSpace = restorestatus.Free

// restoreNeeds is the free space a restore of a backup this size takes:
// the uploaded copy, then about as much again to apply it at the restart.
func restoreNeeds(size int64) int64 { return size + restorestatus.NeedFor(size) }

func tooLargeWords() string {
	return fmt.Sprintf("this file is larger than the %s a restore accepts. Nothing was changed", restorestatus.Size(maxRestoreBytes))
}

// uploadSpaceWords is the refusal for a backup of the given size the disk
// has no room for, with free the space there was before it was saved.
func uploadSpaceWords(dir string, size, free int64, known bool) string {
	if size <= 0 {
		return "the server's disk is full, so the backup could not be saved. Free space on that disk and try again. Nothing was changed"
	}
	need := restoreNeeds(size)
	msg := fmt.Sprintf("not enough disk space for this backup: it needs about %s free in %s, %s to save it and about %s more to apply it at the restart",
		restorestatus.Size(need), dir, restorestatus.Size(size), restorestatus.Size(restorestatus.NeedFor(size)))
	if known {
		msg += fmt.Sprintf(", and %s is free", restorestatus.Size(free))
		if need > free {
			msg += fmt.Sprintf(". Free at least %s more on that disk and try again", restorestatus.Size(need-free))
		}
	} else {
		msg += ". Free space on that disk and try again"
	}
	return msg + ". Nothing was changed"
}
