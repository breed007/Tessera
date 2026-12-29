package tmpfiles

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIs(t *testing.T) {
	for name, want := range map[string]bool{
		".tessera-tmp-backup-123":           true,
		".tessera-tmp-backup-123-journal":   true,
		".tessera-tmp-upload-9-wal":         true,
		".tessera-tmp-upload-9-shm":         true,
		".tessera-tmp-status-42":            true,
		".tessera-tmp-journal-42":           true,
		".tessera-tmp-backup-":              false,
		".tessera-tmp-backup-12a":           false,
		".tessera-tmp-other-12":             false,
		".tessera-tmp-backup-12-wal-x":      false,
		"tessera-backup-2026-12-01-1200.db": false,
		"tessera-backup-123.db":             false,
		"tessera-restore-123.upload":        false,
		".tessera-tmp-backup-123.db":        false,
	} {
		if got := Is(name); got != want {
			t.Errorf("Is(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestIsLegacyUpload(t *testing.T) {
	for name, want := range map[string]bool{
		"tessera-restore-1.upload":           true,
		"tessera-restore-4294967295.upload":  true,
		"tessera-restore-12345678901.upload": false, // more digits than a uint32
		"tessera-restore-.upload":            false,
		"tessera-restore-12a.upload":         false,
		"tessera-restore-12.upload.bak":      false,
		"tessera-restore-12.upload-wal":      false,
		"tessera-restore-12.uploaded":        false,
		"tessera-restore-mine.upload":        false,
		"my-tessera-restore-12.upload":       false,
		"tessera-restore-12.UPLOAD":          false,
		"tessera-restore--12.upload":         false,
		"tessera-backup-123.db":              false,
	} {
		if got := IsLegacyUpload(name); got != want {
			t.Errorf("IsLegacyUpload(%q) = %v, want %v", name, got, want)
		}
	}
}

// Only Tessera's own leftovers go: an operator's files of any similar name
// stay, and so do a link and a file written since this process started.
func TestRemoveLeftovers(t *testing.T) {
	dir := t.TempDir()
	old := started.Add(-time.Hour)
	write := func(name string, mtime time.Time) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
		return p
	}
	keep := []string{
		write("tessera-backup-2026-12-01-1200.db", old), // a downloaded backup
		write("tessera-backup-123.db", old),
		write("tessera-restore-12a.upload", old),
		write("tessera-restore-123.upload.bak", old),
		write("tessera-restore-123.upload", started.Add(time.Minute)), // written since this process started
		write("tessera-backup-x.db", old),
		write("my-tessera-restore-1.upload", old),
		write(".tessera-tmp-backup-77", started.Add(time.Minute)), // in use by this process
	}
	gone := []string{
		write(".tessera-tmp-backup-11", old),
		write(".tessera-tmp-backup-11-journal", old),
		write(".tessera-tmp-upload-12", old),
		write(".tessera-tmp-status-13", old),
		write("tessera-restore-3141592653.upload", old), // a 2.1.2 partial upload
	}
	target := write("target", old)
	link := filepath.Join(dir, ".tessera-tmp-upload-14")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	keep = append(keep, link, target)

	RemoveLeftovers(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, p := range keep {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s removed", filepath.Base(p))
		}
	}
	for _, p := range gone {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s left", filepath.Base(p))
		}
	}
}
