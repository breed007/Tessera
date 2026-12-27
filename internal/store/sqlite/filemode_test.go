//go:build unix

package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// withUmask runs the test under the given umask and restores the old one.
// The umask is process-wide, so tests that use it must not run in parallel.
func withUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

func perm(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// A database Tessera creates, its WAL sidecars and a backup copy are
// owner-only even when the process umask would let anyone read them.
func TestNewDatabaseFilesAreOwnerOnly(t *testing.T) {
	withUmask(t, 0)
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "tessera.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		if got := perm(t, p); got != 0o600 {
			t.Errorf("%s mode %o, want 600", filepath.Base(p), got)
		}
	}
	backup := filepath.Join(dir, "backup.db")
	if err := st.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if got := perm(t, backup); got != 0o600 {
		t.Errorf("backup mode %o, want 600", got)
	}
	if n, err := countMigrations(backup); err != nil || n == 0 {
		t.Errorf("backup has %d migrations (%v), want a usable copy", n, err)
	}
}

// An existing database left world-readable by an older install loses other
// users' access when it is opened, sidecars included; modes already
// stricter stay as they are.
func TestExistingDatabaseFilesLoseOtherAccess(t *testing.T) {
	withUmask(t, 0)
	dir := t.TempDir()
	path := filepath.Join(dir, "tessera.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if n, err := countMigrations(path); err != nil || n == 0 {
		t.Fatalf("reopen: %d migrations, %v", n, err)
	}
	if got := perm(t, path); got != 0o640 {
		t.Errorf("database mode %o, want 640", got)
	}

	// Sidecars left by an unclean stop, checked without SQLite in the way.
	side := filepath.Join(dir, "side.db")
	want := map[string][2]os.FileMode{
		side:          {0o644, 0o640},
		side + "-wal": {0o666, 0o660},
		side + "-shm": {0o600, 0o600},
	}
	for p, m := range want {
		if err := os.WriteFile(p, nil, m[0]); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, m[0]); err != nil {
			t.Fatal(err)
		}
	}
	if err := restrictDBFiles(side); err != nil {
		t.Fatal(err)
	}
	for p, m := range want {
		if got := perm(t, p); got != m[1] {
			t.Errorf("%s mode %o, want %o", filepath.Base(p), got, m[1])
		}
	}
}

func countMigrations(path string) (int, error) {
	st, err := Open(path)
	if err != nil {
		return 0, err
	}
	defer st.Close()
	return st.AppliedMigrations(context.Background())
}
