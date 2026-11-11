package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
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
	tf, err := os.CreateTemp(filepath.Dir(s.dsn), "tessera-backup-*.db")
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
	// Stream to disk beside the database: buffering a multi-gigabyte upload in
	// memory would get the process killed on a small host.
	tf, err := os.CreateTemp(filepath.Dir(s.dsn), "tessera-restore-*.upload")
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
		writeErr(w, http.StatusBadRequest, "upload too large or unreadable")
		return
	}
	if !hasSQLiteHeader(tmp) {
		writeErr(w, http.StatusBadRequest, "not a SQLite database file")
		return
	}
	if err := os.Rename(tmp, s.dsn+".restore"); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Warn("database restore staged — restarting to apply", "bytes", n)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "restarting": true})
	if s.onRestart != nil {
		go s.onRestart()
	}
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
