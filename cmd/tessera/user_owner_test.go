package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// reset-2fa hands the database and every SQLite file beside it back to the
// database's owner on each way out, after the database is closed, and names
// the files from the path when the DSN carries a query (2.1.1 item 7). Run
// as root with the service stopped, SQLite creates the -wal and -shm (or a
// -journal) owned by root; this test records the hand-back instead of
// running as root. The manual check on a host is in the 2.1.1 release
// notes.
func TestResetTwoStepHandsTheFilesBack(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "tessera.db")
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
	owner, ok := fileOwner(dbPath)
	if !ok {
		t.Fatal("no owner for the test database")
	}

	type call struct {
		path     string
		uid, gid int
		open     bool // whether the database was still open (its -shm there)
	}
	var calls []call
	prev := lchown
	lchown = func(p string, uid, gid int) error {
		_, err := os.Stat(dbPath + "-shm")
		calls = append(calls, call{p, uid, gid, err == nil})
		return prev(p, uid, gid)
	}
	t.Cleanup(func() { lchown = prev })

	cfg := filepath.Join(dir, "config.yaml")
	for _, tc := range []struct {
		name, dsn, user, wantErr string
	}{
		{"reset", dbPath, "otto", ""},
		{"unknown account", dbPath, "nobody", "no account"},
		{"DSN with a query", dbPath + "?_pragma=busy_timeout(5000)", "otto", ""},
		{"file: URI", "file:" + dbPath + "?_pragma=busy_timeout(5000)", "otto", ""},
	} {
		calls = nil
		if err := os.WriteFile(cfg, []byte("storage:\n  driver: sqlite\n  dsn: \""+tc.dsn+"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", tc.user})
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
		}
		want := []string{dbPath, dbPath + "-wal", dbPath + "-shm", dbPath + "-journal"}
		if len(calls) != len(want) {
			t.Fatalf("%s: %d ownership calls %+v, want %d", tc.name, len(calls), calls, len(want))
		}
		for i, c := range calls {
			if c.path != want[i] || c.uid != owner.uid || c.gid != owner.gid {
				t.Errorf("%s: call %d = %+v, want %s to %d:%d", tc.name, i, c, want[i], owner.uid, owner.gid)
			}
			if c.open {
				t.Errorf("%s: %s handed back while the database was still open", tc.name, c.path)
			}
		}
	}
}

// Nothing is handed to an owner that could not be read.
func TestRestoreOwnerWithoutAnOwner(t *testing.T) {
	prev := lchown
	n := 0
	lchown = func(string, int, int) error { n++; return nil }
	t.Cleanup(func() { lchown = prev })
	restoreOwner(filepath.Join(t.TempDir(), "tessera.db"), uidGid{-1, -1})
	if n != 0 {
		t.Errorf("%d ownership calls without an owner, want 0", n)
	}
}

// seedDB makes a database with one viewer and returns its path and owner.
func seedDB(t *testing.T) (string, uidGid) {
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
	o, _ := fileOwner(dbPath)
	return dbPath, o
}

// Run as root, reset-2fa becomes the database's owner before it opens the
// database (2.1.1 QA round 1), so a symbolic link planted as a sidecar in
// the service's directory is never followed by root. Where switching is not
// offered it hands the files back afterward; a switch that fails stops the
// command before anything is opened. Root is faked: the test records the
// calls.
func TestResetTwoStepAsRootSwitchesToTheOwner(t *testing.T) {
	prevE, prevD, prevL := geteuid, dropTo, lchown
	t.Cleanup(func() { geteuid, dropTo, lchown = prevE, prevD, prevL })
	geteuid = func() int { return 0 }
	for _, tc := range []struct {
		name      string
		dropErr   error
		wantErr   string
		wantChown bool
	}{
		{"switched", nil, "", false},
		{"not offered", errDropUnsupported, "", true},
		{"switch failed", errors.New("operation not permitted"), "could not switch", false},
	} {
		dbPath, owner := seedDB(t)
		if owner.uid == 0 {
			t.Skip("the test database is owned by root; nothing to switch to")
		}
		var dropped []uidGid
		var opened bool
		dropTo = func(uid, gid int) error {
			_, err := os.Stat(dbPath + "-shm")
			opened = opened || err == nil
			dropped = append(dropped, uidGid{uid, gid})
			return tc.dropErr
		}
		chowns := 0
		lchown = func(string, int, int) error { chowns++; return nil }
		cfg := filepath.Join(filepath.Dir(dbPath), "config.yaml")
		if err := os.WriteFile(cfg, []byte("storage:\n  driver: sqlite\n  dsn: \""+dbPath+"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := run([]string{"user", "reset-2fa", "-config", cfg, "-user", "otto"})
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.wantErr)
		}
		if len(dropped) != 1 || dropped[0] != owner {
			t.Errorf("%s: switched to %v, want once to %v", tc.name, dropped, owner)
		}
		if opened {
			t.Errorf("%s: the database was open before the switch", tc.name)
		}
		if got := chowns > 0; got != tc.wantChown {
			t.Errorf("%s: %d ownership calls, want them %v", tc.name, chowns, tc.wantChown)
		}
	}
}

func TestDBFileOf(t *testing.T) {
	for dsn, want := range map[string]string{
		"/var/lib/tessera/tessera.db":                              "/var/lib/tessera/tessera.db",
		"tessera.db?_pragma=busy_timeout(5000)":                    "tessera.db",
		"file:/var/lib/tessera/tessera.db?_pragma=foreign_keys(1)": "/var/lib/tessera/tessera.db",
		"file:///var/lib/tessera/tessera.db":                       "/var/lib/tessera/tessera.db",
		"file://localhost/var/lib/my%20data/tessera.db":            "/var/lib/my data/tessera.db",
		"file:tessera.db":                                          "tessera.db",
		"file::memory:":                                            "",
		"file:x.db?mode=memory":                                    "",
		"file://otherhost/x.db":                                    "",
		":memory:":                                                 "",
	} {
		got, ok := dbFileOf(dsn)
		if got != want || ok != (want != "") {
			t.Errorf("dbFileOf(%q) = %q, %v; want %q", dsn, got, ok, want)
		}
	}
}
