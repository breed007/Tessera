package main

import (
	"context"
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
