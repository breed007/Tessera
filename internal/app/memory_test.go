package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// An in-memory instance writes nothing into the directory it is started in,
// even when that directory is not writable (2.1.3 QA: "mkdir .: permission
// denied"). Its setup token goes to a private directory of its own, the
// master key is never written, and Close removes the directory.
func TestInMemoryInstanceKeepsOutOfWorkingDir(t *testing.T) {
	for _, dsn := range []string{":memory:", "file::memory:?cache=shared", "file:x.db?mode=memory", "file:y.db?vfs=memdb"} {
		t.Run(dsn, func(t *testing.T) {
			cwd := t.TempDir()
			t.Chdir(cwd)
			if os.Geteuid() != 0 { // root writes anywhere; the emptiness check still applies
				if err := os.Chmod(cwd, 0o500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(cwd, 0o700) })
			}
			cfg := daemonConfig(cwd, "127.0.0.1:0")
			cfg.Storage.DSN = dsn
			cfg.Secrets.SecretKey = ""

			a, err := NewDaemon(context.Background(), cfg, quiet)
			if err != nil {
				t.Fatalf("NewDaemon: %v", err)
			}
			scratch := a.scratch
			if scratch == "" {
				t.Fatal("no private directory for the in-memory instance")
			}
			if rel, err := filepath.Rel(cwd, scratch); err == nil && filepath.IsLocal(rel) {
				t.Errorf("private directory %s is inside the working directory", scratch)
			}
			fi, err := os.Stat(scratch)
			if err != nil {
				t.Fatal(err)
			}
			if perm := fi.Mode().Perm(); perm != 0o700 {
				t.Errorf("private directory mode = %o, want 700", perm)
			}
			if _, err := os.Stat(filepath.Join(scratch, "setup-token")); err != nil {
				t.Errorf("setup token not in the private directory: %v", err)
			}
			if _, err := os.Stat(filepath.Join(scratch, "secret.key")); !os.IsNotExist(err) {
				t.Errorf("an in-memory instance wrote secret.key (stat err %v)", err)
			}
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(scratch); !os.IsNotExist(err) {
				t.Errorf("Close left the private directory %s (stat err %v)", scratch, err)
			}
			if entries, _ := os.ReadDir(cwd); len(entries) > 0 {
				t.Errorf("in-memory instance left %v in the working directory", entries)
			}
		})
	}
}

// A file-backed install is unchanged: the key and the setup token live in
// the data directory, and there is no private directory to remove.
func TestFileInstanceKeepsDataDir(t *testing.T) {
	dir := t.TempDir()
	cfg := daemonConfig(dir, "127.0.0.1:0")
	cfg.Secrets.SecretKey = ""
	a, err := NewDaemon(context.Background(), cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if a.scratch != "" {
		t.Errorf("file-backed instance got a private directory %s", a.scratch)
	}
	for _, name := range []string{"secret.key", "setup-token"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s not in the data directory: %v", name, err)
		}
	}
}
