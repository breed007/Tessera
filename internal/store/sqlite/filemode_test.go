//go:build unix

package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"strings"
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
	if err := restrictDBFiles(side, true); err != nil {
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

// A plain path with a query opens the file before the '?', like the driver
// does: the real database is the one made owner-only, and no empty file
// appears under the literal DSN.
func TestQueryDSNTightensTheRealFile(t *testing.T) {
	withUmask(t, 0)
	dir := t.TempDir()
	path := filepath.Join(dir, "tessera.db")
	dsn := path + "?_pragma=busy_timeout(5000)"
	st, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err := os.Stat(dsn); !os.IsNotExist(err) {
		t.Errorf("stray file at the literal DSN (%v)", err)
	}
	if got := perm(t, path); got != 0o600 {
		t.Errorf("database mode %o, want 600", got)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if got := perm(t, path); got != 0o640 {
		t.Errorf("reopened database mode %o, want 640 (other access removed)", got)
	}
}

func TestFilePath(t *testing.T) {
	for dsn, want := range map[string]string{
		"/var/lib/tessera/tessera.db":                    "/var/lib/tessera/tessera.db",
		"/var/lib/tessera/tessera.db?_pragma=foo(1)&x=y": "/var/lib/tessera/tessera.db",
		"tessera.db?": "tessera.db",
	} {
		if got, ok := FilePath(dsn); !ok || got != want {
			t.Errorf("FilePath(%q) = %q, %v; want %q", dsn, got, ok, want)
		}
	}
	for _, dsn := range []string{"", ":memory:", "file:tessera.db?mode=ro"} {
		if _, ok := FilePath(dsn); ok {
			t.Errorf("FilePath(%q) reported a plain file", dsn)
		}
	}
}

// The database a restore set aside, and a staged restore, hold the same data
// as the live one, so opening the database tightens them too. On Docker and
// other installs without the package scripts, nothing else would.
func TestOwnedSiblingsLoseOtherAccess(t *testing.T) {
	withUmask(t, 0)
	dir := t.TempDir()
	path := filepath.Join(dir, "tessera.db")
	for _, sfx := range []string{".prev", ".prev-wal", ".restore"} {
		if err := os.WriteFile(path+sfx, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	unrelated := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(unrelated, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	for _, sfx := range []string{".prev", ".prev-wal", ".restore"} {
		if got := perm(t, path+sfx); got != 0o640 {
			t.Errorf("%s mode %o, want 640", sfx, got)
		}
	}
	if got := perm(t, unrelated); got != 0o644 {
		t.Errorf("a file Tessera does not own changed to %o", got)
	}
}

// A sibling planted as a symbolic link is not followed when other access is
// removed (2.1.1): the link's target keeps its mode.
func TestLinkedSiblingIsNotFollowed(t *testing.T) {
	withUmask(t, 0)
	dir := t.TempDir()
	path := filepath.Join(dir, "tessera.db")
	canary := filepath.Join(t.TempDir(), "canary")
	if err := os.WriteFile(canary, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(canary, path+".prev"); err != nil {
		t.Fatal(err)
	}
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if got := perm(t, canary); got != 0o644 {
		t.Errorf("the link's target changed to %o", got)
	}
}

// DatabaseFile is the one DSN-to-path rule for the lock, the secret key,
// backups, restores and messages (2.1.3 items 2 and 3).
func TestDatabaseFile(t *testing.T) {
	for dsn, want := range map[string]string{
		"/var/lib/tessera/tessera.db":                              "/var/lib/tessera/tessera.db",
		"tessera.db":                                               "tessera.db",
		"data/tessera.db?_pragma=busy_timeout(5000)":               "data/tessera.db",
		"file:/var/lib/tessera/tessera.db?_pragma=foreign_keys(1)": "/var/lib/tessera/tessera.db",
		"file:/var/lib/tessera/tessera.db?mode=rwc&_pragma=x(1)":   "/var/lib/tessera/tessera.db",
		"file:///var/lib/tessera/tessera.db":                       "/var/lib/tessera/tessera.db",
		"file:///var/lib/tessera/tessera.db?mode=ro":               "/var/lib/tessera/tessera.db",
		"file://localhost/var/lib/my%20data/tessera.db":            "/var/lib/my data/tessera.db",
		"file:tessera.db":                                          "tessera.db",
		"file:data/tessera.db?cache=shared":                        "data/tessera.db",
		"file:a%20b/x%25zz.db":                                     "a b/x%zz.db",
		"file:x%2Fy.db?_pragma=a(1)&_pragma=b(2)":                  "x/y.db",
		"file:x.db?mode=%6demory":                                  "",
		"file:tessera.db#part":                                     "",
		"file::memory:":                                            "",
		"file::memory:?cache=shared":                               "",
		"file:x.db?mode=memory":                                    "",
		"file:x.db?cache=shared&mode=memory":                       "",
		"file:/x.db?vfs=memdb":                                     "",
		"file://otherhost/x.db":                                    "",
		"file:":                                                    "",
		"file://":                                                  "",
		":memory:":                                                 "",
		"":                                                         "",
	} {
		got, ok := DatabaseFile(dsn)
		if got != want || ok != (want != "") {
			t.Errorf("DatabaseFile(%q) = %q, %v; want %q", dsn, got, ok, want)
		}
	}
}

// A database opened through a file: URI gets the owner-only mode a plain
// path gets, and an error from it names the file, not the query.
func TestOpenFileURI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tessera.db")
	st, err := Open("file:" + path + "?_pragma=busy_timeout(1000)")
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if got := perm(t, path); got != newFileMode {
		t.Errorf("new database through a file: URI has mode %o, want %o", got, newFileMode)
	}
	if _, err := os.Stat(filepath.Join(dir, "file:"+path)); err == nil {
		t.Error("the URI was taken as a relative path")
	}

	// mode=rw does not create a missing file; SQLite reports it, by path.
	missing := filepath.Join(dir, "missing.db")
	_, err = Open("file:" + missing + "?mode=rw&_pragma=busy_timeout(1000)")
	if err == nil {
		t.Fatal("mode=rw opened a missing database")
	}
	if _, serr := os.Stat(missing); serr == nil {
		t.Error("mode=rw created the database file")
	}
	if msg := err.Error(); !strings.Contains(msg, missing+":") || strings.Contains(msg, "_pragma") || strings.Contains(msg, "mode=") {
		t.Errorf("error %q should name %s without the query", msg, missing)
	}
}

// A file: URI SQLite would read differently from DatabaseFile is refused
// before anything is created (2.1.3 QA), so the lock, the file modes and the
// database cannot land in different places.
func TestCheckDSNRefusesAmbiguousURIs(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, dsn := range []string{
		"file:dup.db?mode=memory&mode=rwc",
		"file:dup.db?vfs=memdb&vfs=unix",
		"file:frag.db#x?mode=memory",
		"file:a%20b/x%zz.db",
		"file:x.db?%zz=1",
		"file:x%0.db",
		"file:x%00.db",
		"file:x.db?mode=bogus",
		"file://otherhost/x.db",
		"file:x.db?mode=rwc&mode=rwc",
		"file:x.db?mode", "file:x.db?mode=", "file:x.db?_pragma=a(1)&mode=",
		"file:x.db?vfs", "file:x.db?vfs=",
		"file:x.db?secret-token=synthetic&mode=",
	} {
		err := CheckDSN(dsn)
		if err == nil || !strings.Contains(err.Error(), "storage.dsn in the config file") {
			t.Errorf("CheckDSN(%q) = %v, want a storage.dsn error", dsn, err)
		} else if strings.Contains(err.Error(), dsn) || strings.Contains(err.Error(), "synthetic") {
			t.Errorf("CheckDSN(%q) repeats the DSN: %v", dsn, err)
		}
		if st, err := Open(dsn); err == nil {
			st.Close()
			t.Errorf("Open(%q) succeeded", dsn)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) > 0 {
		t.Errorf("refused DSNs created %v", entries)
	}
	for _, dsn := range []string{"tessera.db", "tessera.db?_pragma=x(1)", ":memory:", "file::memory:?cache=shared",
		"file:x.db?_pragma=a(1)&_pragma=b(2)", "file:a%20b/x%25zz.db", "file:///var/lib/tessera/tessera.db?mode=ro"} {
		if err := CheckDSN(dsn); err != nil {
			t.Errorf("CheckDSN(%q) = %v", dsn, err)
		}
	}
}

// A valid escape opens the file SQLite decodes it to, 0600, in the
// directory DatabaseFile names.
func TestOpenEscapedFileURI(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "a b"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	dsn := "file:a%20b/x%25zz.db"
	st, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	path, _ := DatabaseFile(dsn)
	if got := perm(t, filepath.Join(dir, path)); got != newFileMode {
		t.Errorf("%s has mode %o, want %o", path, got, newFileMode)
	}
	if n, err := countMigrations(filepath.Join(dir, path)); err != nil || n == 0 {
		t.Errorf("SQLite did not write %s: %d migrations, %v", path, n, err)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "a b"))
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "x%zz.db") {
			t.Errorf("unexpected file %s in a b", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "a%20b")); err == nil {
		t.Error("a%20b was created")
	}
}

// Where 2.1.2 opened a refused DSN, the fix-it line keeps the file it
// opened, so an upgrade does not start on a new, empty database (2.1.3 QA).
func TestCheckDSNAdviceKeepsTheFile(t *testing.T) {
	for dsn, want := range map[string]string{
		"file:t%00x.db":                    "end the path where the %00 was",
		"file:t.db#x":                      "remove the # and everything after it",
		"file:x%zz.db":                     "write that % as %25",
		"file:x.db?mode=memory&mode=rwc":   "keep only the last one",
		"file:x.db?vfs=unix&vfs=unix-none": "keep only the last one",
		"file:x.db?k=a%00b":                "remove the %00 and the rest of that name or value",
	} {
		if err := CheckDSN(dsn); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CheckDSN(%q) = %v, want advice %q", dsn, err, want)
		}
	}
}
