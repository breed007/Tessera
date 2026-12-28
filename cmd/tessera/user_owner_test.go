package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// seedDB makes a database with one viewer in a new directory and returns
// its path.
func seedDB(t *testing.T) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "tessera.db")
	ctx := context.Background()
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := account.NewManager(st).CreateUser(ctx, "seed", "otto", "synthetic-pass-1", account.RoleViewer); err != nil {
		t.Fatal(err)
	}
	st.Close()
	return dbPath
}

func writeConfig(t *testing.T, dir, dsn string) string {
	t.Helper()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("storage:\n  driver: sqlite\n  dsn: \""+dsn+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// fakeRoot makes reset-2fa believe it runs as root and records the switch.
func fakeRoot(t *testing.T, drop func(uid, gid int) error) {
	t.Helper()
	prevE, prevD := geteuid, dropTo
	t.Cleanup(func() { geteuid, dropTo = prevE, prevD })
	geteuid = func() int { return 0 }
	dropTo = drop
}

// Run as root, reset-2fa becomes the database's owner before it opens the
// database, so nothing planted in the service's directory is followed by
// root. A platform without the switch, or a switch that fails, stops the
// command before anything is opened. Root is faked: the test records the
// calls.
func TestResetTwoStepAsRootSwitchesToTheOwner(t *testing.T) {
	for _, tc := range []struct {
		name, dsnSuffix string
		dropErr         error
		wantErr         string
	}{
		{"switched", "", nil, ""},
		{"switched, DSN with a query", "?_pragma=busy_timeout(5000)", nil, ""},
		{"not offered", "", errDropUnsupported, "cannot switch"},
		{"switch failed", "", errors.New("operation not permitted"), "could not switch"},
	} {
		dbPath := seedDB(t)
		want, err := lstatFacts(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		if want.uid == 0 {
			t.Skip("the test database is owned by root; nothing to switch to")
		}
		var dropped []uidGid
		opened := false
		fakeRoot(t, func(uid, gid int) error {
			_, err := os.Stat(dbPath + "-shm")
			opened = opened || err == nil
			dropped = append(dropped, uidGid{uid, gid})
			return tc.dropErr
		})
		cfg := writeConfig(t, filepath.Dir(dbPath), dbPath+tc.dsnSuffix)
		err = run([]string{"user", "reset-2fa", "-config", cfg, "-user", "otto"})
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
		}
		if len(dropped) != 1 || dropped[0] != (uidGid{want.uid, want.gid}) {
			t.Errorf("%s: switched to %v, want once to %d:%d", tc.name, dropped, want.uid, want.gid)
		}
		if opened {
			t.Errorf("%s: the database was open before the switch", tc.name)
		}
	}
}

// A database path or directory that is a symbolic link is refused as root,
// before anything is opened or switched: Lstat decides, and root never acts
// on the file a link names (2.1.1 QA round 2). The canary keeps its mode;
// before, the store's permission tightening stripped other access from it.
func TestResetTwoStepAsRootRefusesLinks(t *testing.T) {
	real := seedDB(t)
	canary := filepath.Join(t.TempDir(), "canary")
	if err := os.WriteFile(canary, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(canary, 0o644); err != nil { // past the umask
		t.Fatal(err)
	}
	linkedDB := filepath.Join(t.TempDir(), "tessera.db")
	if err := os.Symlink(canary, linkedDB); err != nil {
		t.Fatal(err)
	}
	linkedDir := filepath.Join(t.TempDir(), "data")
	if err := os.Symlink(filepath.Dir(real), linkedDir); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, dsn, wantErr string }{
		{"database is a link", linkedDB, "symbolic link"},
		{"directory is a link", filepath.Join(linkedDir, "tessera.db"), "symbolic link"},
	} {
		switched := false
		fakeRoot(t, func(int, int) error { switched = true; return nil })
		cfg := writeConfig(t, t.TempDir(), tc.dsn)
		err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", "otto"})
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), "sudo -u tessera") {
			t.Errorf("%s: err = %v, want a refusal naming the link and the way around it", tc.name, err)
		}
		if switched {
			t.Errorf("%s: switched user for a linked database", tc.name)
		}
	}
	if fi, err := os.Stat(canary); err != nil || fi.Mode().Perm() != 0o644 || fi.Size() != 1 {
		t.Errorf("canary changed: %v, %v", fi, err)
	}
	if _, err := os.Lstat(linkedDB + "-wal"); err == nil {
		t.Error("a -wal was created beside the linked database")
	}
}

// A database file with a second hard link is refused as root, before any
// switch: whoever can write the data directory could link in a file owned
// by another account, and root would become that account (2.1.1 QA
// backlog). Run as the owner, the same database opens as before.
func TestResetTwoStepAsRootRefusesHardLinks(t *testing.T) {
	dbPath := seedDB(t)
	if err := os.Link(dbPath, filepath.Join(t.TempDir(), "other")); err != nil {
		t.Skipf("cannot make a hard link here: %v", err)
	}
	cfg := writeConfig(t, filepath.Dir(dbPath), dbPath)
	switched := false
	fakeRoot(t, func(int, int) error { switched = true; return nil })
	err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", "otto"})
	if err == nil || !strings.Contains(err.Error(), "2 hard links") || !strings.Contains(err.Error(), "sudo -u tessera") {
		t.Errorf("as root: err = %v, want a refusal naming the links and the way around it", err)
	}
	if switched {
		t.Error("switched user for a database with a second hard link")
	}
	if _, err := os.Lstat(dbPath + "-shm"); err == nil {
		t.Error("the database was opened")
	}
	geteuid = func() int { return 1000 }
	if err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", "otto"}); err != nil {
		t.Errorf("as the owner: %v", err)
	}
}

// A database the account can read but not write is reported as that, not
// as one that needs migrating (2.1.2 QA). Read-only file and read-only
// directory both count.
func TestResetTwoStepReadOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a file whatever its mode")
	}
	for _, tc := range []struct {
		name          string
		dir           bool
		mode, restore os.FileMode
	}{
		{"read-only file (SQLITE_READONLY)", false, 0o400, 0o600},
		{"read-only directory (SQLITE_READONLY_DIRECTORY)", true, 0o500, 0o700},
	} {
		dbPath := seedDB(t)
		target := dbPath
		if tc.dir {
			target = filepath.Dir(dbPath)
		}
		if err := os.Chmod(target, tc.mode); err != nil {
			t.Fatal(err)
		}
		cfg := writeConfig(t, t.TempDir(), dbPath)
		err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", "otto"})
		_ = os.Chmod(target, tc.restore)
		if err == nil || !strings.Contains(err.Error(), "can be read but not written") || !strings.Contains(err.Error(), dbPath) || strings.Contains(err.Error(), "migrate") {
			t.Errorf("%s: err = %v, want the read-only advice naming the path, no mention of migrate", tc.name, err)
		}
	}
}

// A database SQLite cannot open is reported as that, with what to check,
// rather than as a database that needs migrating (2.1.1 QA backlog).
func TestResetTwoStepCannotOpen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open a file whatever its mode")
	}
	dbPath := seedDB(t)
	if err := os.Chmod(dbPath, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dbPath, 0o600) })
	// The message names the file alone, not a file: URI's query (2.1.3).
	for _, dsn := range []string{dbPath, "file:" + dbPath + "?_pragma=busy_timeout(5000)&mode=rwc"} {
		cfg := writeConfig(t, filepath.Dir(dbPath), dsn)
		err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", "otto"})
		if err == nil || !strings.Contains(err.Error(), "cannot open the database at "+dbPath) || strings.Contains(err.Error(), "migrate") {
			t.Errorf("%s: err = %v, want the cannot-open advice and no mention of migrate", dsn, err)
		}
		if err != nil && (strings.Contains(err.Error(), "_pragma") || strings.Contains(err.Error(), "mode=") || strings.Contains(err.Error(), "file:")) {
			t.Errorf("%s: err = %v, want the database path without the DSN query", dsn, err)
		}
	}
}

// rootPlan opens a root-owned database as root only in a directory no
// other account can write; anything it cannot tell refuses.
func TestRootPlan(t *testing.T) {
	dir := func(uid, gid int, perm fs.FileMode) fileFacts {
		return fileFacts{uid: uid, gid: gid, mode: fs.ModeDir | perm}
	}
	file := func(uid int) fileFacts { return fileFacts{uid: uid, gid: uid, mode: 0o640} }
	for _, tc := range []struct {
		name     string
		dir, db  fileFacts
		switchTo bool
		refused  bool
	}{
		{"service-owned", dir(998, 998, 0o750), file(998), true, false},
		{"root-owned in a root-only directory", dir(0, 0, 0o755), file(0), false, false},
		{"root-owned, group root may write", dir(0, 0, 0o775), file(0), false, false},
		{"root-owned in the service's directory", dir(998, 998, 0o750), file(0), false, true},
		{"root-owned, group writable by another group", dir(0, 998, 0o770), file(0), false, true},
		{"root-owned, world writable", dir(0, 0, 0o777), file(0), false, true},
		{"database is a link", dir(998, 998, 0o750), fileFacts{uid: 0, mode: fs.ModeSymlink | 0o777}, false, true},
		{"directory is a link", fileFacts{uid: 998, mode: fs.ModeSymlink | 0o777}, file(998), false, true},
		{"not a regular file", dir(998, 998, 0o750), fileFacts{uid: 998, mode: fs.ModeNamedPipe | 0o640}, false, true},
		{"owner unknown", dir(-1, -1, 0o750), file(-1), false, true},
		{"one link", dir(998, 998, 0o750), fileFacts{uid: 998, gid: 998, nlink: 1, mode: 0o640}, true, false},
		{"a second hard link", dir(998, 998, 0o750), fileFacts{uid: 999, gid: 999, nlink: 2, mode: 0o640}, false, true},
		{"root-owned with a second hard link", dir(0, 0, 0o755), fileFacts{uid: 0, nlink: 2, mode: 0o640}, false, true},
	} {
		owner, switchTo, err := rootPlan("/var/lib/tessera/tessera.db", tc.dir, tc.db)
		if (err != nil) != tc.refused || switchTo != tc.switchTo {
			t.Errorf("%s: switch %v, err %v; want switch %v, refused %v", tc.name, switchTo, err, tc.switchTo, tc.refused)
		}
		if tc.switchTo && owner != (uidGid{tc.db.uid, tc.db.gid}) {
			t.Errorf("%s: owner %v", tc.name, owner)
		}
	}
}

// A relative storage.dsn is resolved before the switch: the owner may not
// be able to read the directory root started in (/root). The fake switch
// moves to another directory, so a path left relative would open a new,
// empty database there.
func TestResetTwoStepResolvesARelativeDSN(t *testing.T) {
	dbPath := seedDB(t)
	t.Chdir(filepath.Dir(dbPath))
	elsewhere := t.TempDir()
	fakeRoot(t, func(int, int) error { return os.Chdir(elsewhere) })
	cfg := writeConfig(t, filepath.Dir(dbPath), "tessera.db?_pragma=busy_timeout(5000)")
	if err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", "otto"}); err != nil {
		t.Errorf("relative DSN: %v", err)
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "tessera.db")); err == nil {
		t.Error("opened a database relative to the directory after the switch")
	}
}

func TestAbsoluteDSN(t *testing.T) {
	cwd, _ := os.Getwd()
	for dsn, want := range map[string][2]string{
		"/var/lib/tessera/tessera.db":                   {"/var/lib/tessera/tessera.db", "/var/lib/tessera/tessera.db"},
		"tessera.db?_pragma=busy_timeout(5000)":         {filepath.Join(cwd, "tessera.db") + "?_pragma=busy_timeout(5000)", filepath.Join(cwd, "tessera.db")},
		"file:tessera.db?_pragma=foreign_keys(1)":       {"file:" + filepath.Join(cwd, "tessera.db") + "?_pragma=foreign_keys(1)", filepath.Join(cwd, "tessera.db")},
		"file:///var/lib/tessera/tessera.db":            {"file:/var/lib/tessera/tessera.db", "/var/lib/tessera/tessera.db"},
		"file://localhost/var/lib/my%20data/tessera.db": {"file:/var/lib/my data/tessera.db", "/var/lib/my data/tessera.db"},
	} {
		gotDSN, gotPath, err := absoluteDSN(dsn)
		if err != nil || gotDSN != want[0] || gotPath != want[1] {
			t.Errorf("absoluteDSN(%q) = %q, %q, %v; want %q, %q", dsn, gotDSN, gotPath, err, want[0], want[1])
		}
	}
	if _, _, err := absoluteDSN(":memory:"); err == nil {
		t.Error("an in-memory DSN was accepted")
	}
}

// reset-2fa and fixture refuse an in-memory DSN without repeating it: its
// query could hold something private (2.1.3 QA).
func TestInMemoryDSNErrorsDoNotRepeatTheQuery(t *testing.T) {
	dir := t.TempDir()
	cfg := writeConfig(t, dir, "file::memory:?cache=shared&k=synthetic-secret")
	for _, args := range [][]string{
		{"user", "reset-2fa", "-config", cfg, "-user", "otto"},
		{"fixture", "-config", cfg, "-subject", "192.0.2.77", "-out", filepath.Join(dir, "f.json")},
	} {
		var err error
		_ = captureStderr(t, func() { err = run(args) })
		if err == nil || !strings.Contains(err.Error(), "in-memory database") || strings.Contains(err.Error(), "synthetic-secret") {
			t.Errorf("%s: err = %v, want the in-memory refusal without the query", args[0], err)
		}
	}
}
