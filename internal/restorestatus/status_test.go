package restorestatus

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
