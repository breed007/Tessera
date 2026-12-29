package restorestatus

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/store/sqlite"
)

func TestWriteRead(t *testing.T) {
	db := filepath.Join(t.TempDir(), "tessera.db")
	if _, ok := Read(db); ok {
		t.Fatal("a status with nothing written")
	}
	in := Status{At: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), Outcome: WillRetry, Reason: "disk_full", Attempts: 2}
	if err := Write(db, in); err != nil {
		t.Fatal(err)
	}
	out, ok := Read(db)
	if !ok || out != in {
		t.Errorf("read %+v, want %+v", out, in)
	}
	if err := os.WriteFile(Path(db), []byte("{half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := Read(db); ok {
		t.Error("a damaged status file read as a status")
	}
}

type code int

func (c code) Error() string { return fmt.Sprintf("synthetic sqlite error %d", int(c)) }
func (c code) Code() int     { return int(c) }

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		err       error
		reason    string
		permanent bool
	}{
		{code(sqlite.CodeFull), "disk_full", false},
		{code(sqlite.CodeReadOnly), "read_only", false},
		{code(sqlite.CodeBusy), "busy", false},
		{code(sqlite.CodeIOErr | 10<<8), "io", false},
		{code(sqlite.CodeCorrupt), "damaged", true},
		{code(sqlite.CodeNotADB), "not_a_database", true},
		{code(1), "migration", true},
		{&fs.PathError{Op: "rename", Path: "x", Err: syscall.ENOSPC}, "disk_full", false},
		{&fs.PathError{Op: "rename", Path: "x", Err: syscall.EROFS}, "read_only", false},
		{&fs.PathError{Op: "rename", Path: "x", Err: syscall.EACCES}, "permissions", false},
		{fmt.Errorf("x: %w", sqlite.ErrNewerSchema), "newer", true},
		{fmt.Errorf("x: %w", sqlite.ErrForeignSchema), "foreign_schema", true},
		{fmt.Errorf("x: %w", sqlite.ErrDamaged), "damaged", true},
		{fmt.Errorf("x: %w", sqlite.ErrBrokenReferences), "broken_references", true},
		{fmt.Errorf("x: %w", sqlite.ErrNotTessera), "not_tessera", true},
		{errors.New("something unexpected"), "other", false},
	} {
		got := Classify(c.err)
		if got.Reason != c.reason || got.Permanent != c.permanent || got.Message == "" || got.Next == "" {
			t.Errorf("%v → %+v, want %s permanent=%v", c.err, got, c.reason, c.permanent)
		}
	}
}

// An I/O error or a file SQLite could not open is a full disk when the
// directory has less room than the restore needs, and a full disk names
// the figures.
func TestClassifyAtSpace(t *testing.T) {
	dir := t.TempDir()
	free, ok := Free(dir)
	if !ok {
		t.Skip("no free-space figure on this system")
	}
	huge := free + 10<<30
	for _, err := range []error{code(sqlite.CodeCantOpen), code(sqlite.CodeIOErr), code(sqlite.CodeFull)} {
		c := ClassifyAt(err, dir, huge)
		if c.Reason != "disk_full" || c.Permanent {
			t.Errorf("%v with too little space → %+v", err, c)
			continue
		}
		if !strings.Contains(c.Message, "needs about "+Size(huge)+" free in "+dir) || !strings.Contains(c.Message, "is free") {
			t.Errorf("message %q", c.Message)
		}
		if !strings.HasPrefix(c.Next, "Free at least ") {
			t.Errorf("next %q", c.Next)
		}
	}
	if c := ClassifyAt(code(sqlite.CodeCantOpen), dir, 1); c.Reason != "io" {
		t.Errorf("CANTOPEN with room to spare → %s, want io", c.Reason)
	}
	if c := ClassifyAt(code(sqlite.CodeFull), dir, 1); !strings.Contains(c.Next, "at least 1 KB is free") {
		t.Errorf("full with room now → next %q", c.Next)
	}
}

func TestSize(t *testing.T) {
	for n, want := range map[int64]string{0: "1 KB", 1500: "1 KB", 3 << 20: "3.0 MB", 2 << 30: "2.0 GB"} {
		if got := Size(n); got != want {
			t.Errorf("Size(%d) = %q, want %q", n, got, want)
		}
	}
}
