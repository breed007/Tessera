package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/config"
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
			if a.scratch == nil {
				t.Fatal("no private directory for the in-memory instance")
			}
			scratch := a.scratch.path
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
	if a.scratch != nil {
		t.Errorf("file-backed instance got a private directory %s", a.scratch.path)
	}
	for _, name := range []string{"secret.key", "setup-token"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s not in the data directory: %v", name, err)
		}
	}
}

// The temporary directory must be absolute, and no other user may be able
// to replace an entry in it (2.1.3 QA).
func TestPrivateTempRoot(t *testing.T) {
	base := t.TempDir()
	mk := func(name string, mode os.FileMode) string {
		d := filepath.Join(base, name)
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, mode); err != nil {
			t.Fatal(err)
		}
		return d
	}
	private := mk("private", 0o700)
	sticky := mk("sticky", 0o777|os.ModeSticky)
	open := mk("open", 0o777)
	group := mk("group", 0o770)
	link := filepath.Join(base, "link")
	if err := os.Symlink(open, link); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{private, sticky} {
		if _, err := privateTempRoot(dir); err != nil {
			t.Errorf("%s refused: %v", filepath.Base(dir), err)
		}
	}
	for _, dir := range []string{".", "tmp", open, group, link, filepath.Join(base, "missing")} {
		_, err := privateTempRoot(dir)
		if err == nil {
			t.Errorf("%s accepted", dir)
		} else if !strings.Contains(err.Error(), "TMPDIR") {
			t.Errorf("%s: error does not say to set TMPDIR: %v", dir, err)
		}
	}
}

// A relative TMPDIR is refused before anything is written, rather than
// putting the private directory in the working directory.
func TestInMemoryRelativeTMPDIRRefused(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	t.Setenv("TMPDIR", ".")
	cfg := daemonConfig(cwd, "127.0.0.1:0")
	cfg.Storage.DSN = ":memory:"
	if a, err := NewDaemon(context.Background(), cfg, quiet); err == nil {
		a.Close()
		t.Fatal("NewDaemon accepted TMPDIR=.")
	}
	if entries, _ := os.ReadDir(cwd); len(entries) > 0 {
		t.Errorf("refused start left %v in the working directory", entries)
	}
}

// A private directory moved away and replaced is noticed: writes are
// refused, and shutdown does not remove the replacement.
func TestScratchDirReplaced(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	d, err := newScratchDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := d.check(); err != nil {
		t.Fatalf("fresh directory: %v", err)
	}
	moved := d.path + "-moved"
	if err := os.Rename(d.path, moved); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(moved) })
	if err := os.Mkdir(d.path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.check(); err == nil {
		t.Error("check accepted a replaced directory")
	}
	if _, _, err := newSetupToken(d.path, d.check); err == nil {
		t.Error("setup token written into a replaced directory")
	}
	if err := d.remove(); err == nil {
		t.Error("remove deleted a replaced directory")
	}
	if _, err := os.Stat(d.path); err != nil {
		t.Errorf("replacement was removed: %v", err)
	}
	_ = os.RemoveAll(d.path)
	if err := os.Symlink(moved, d.path); err != nil {
		t.Fatal(err)
	}
	if err := d.check(); err == nil {
		t.Error("check accepted a symlink to the original directory")
	}
	_ = os.Remove(d.path)
}

// Every directory above TMPDIR must pass the same rule: a private TMPDIR
// under a directory others can write without the sticky bit is refused
// (2.1.3 QA).
func TestPrivateTempRootChecksParents(t *testing.T) {
	base := t.TempDir()
	open := filepath.Join(base, "open")
	inner := filepath.Join(open, "inner")
	if err := os.MkdirAll(inner, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(open, 0o700) })
	_, err := privateTempRoot(inner)
	if err == nil {
		t.Fatal("a private TMPDIR under a world-writable, non-sticky directory was accepted")
	}
	if !strings.Contains(err.Error(), open) || !strings.Contains(err.Error(), "TMPDIR") {
		t.Errorf("error does not name the parent or say to set TMPDIR: %v", err)
	}
	if err := os.Chmod(open, 0o777|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if _, err := privateTempRoot(inner); err != nil {
		t.Errorf("a sticky parent was refused: %v", err)
	}
}

// Start-up refusals of the config's content exit with the status systemd
// does not restart on (2.1.3 QA).
func TestStartupRefusalsAreConfigErrors(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	t.Setenv("TMPDIR", ".")
	mem := daemonConfig(cwd, "127.0.0.1:0")
	mem.Storage.DSN = ":memory:"
	dsn := daemonConfig(t.TempDir(), "127.0.0.1:0")
	dsn.Storage.DSN = "file:frag.db#x"
	key := daemonConfig(t.TempDir(), "127.0.0.1:0")
	key.Secrets.SecretKey = "not-a-key"
	driver := daemonConfig(t.TempDir(), "127.0.0.1:0")
	driver.Storage.Driver = "synthetic-driver"
	for name, cfg := range map[string]config.Config{"relative TMPDIR": mem, "bad file: URI": dsn, "bad secret key": key, "unsupported driver": driver} {
		a, err := NewDaemon(context.Background(), cfg, quiet)
		if err == nil {
			a.Close()
			t.Errorf("%s: started", name)
			continue
		}
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v is not ErrConfig", name, err)
		}
	}
}

// Start-up failures that depend on the state of files are not config
// refusals: a mount that is not ready or a certificate renewal in progress
// clears up, so they exit 1 and the service manager tries again.
func TestStartupFileStateIsRetried(t *testing.T) {
	cwd := t.TempDir()
	missingTmp := daemonConfig(cwd, "127.0.0.1:0")
	missingTmp.Storage.DSN = ":memory:"
	certDir := t.TempDir()
	tlsMissing := daemonConfig(t.TempDir(), "127.0.0.1:0")
	tlsMissing.API.TLS = true
	tlsMissing.API.TLSCertFile = filepath.Join(certDir, "missing.pem")
	tlsMissing.API.TLSKeyFile = tlsMissing.API.TLSCertFile
	tlsDir := daemonConfig(t.TempDir(), "127.0.0.1:0")
	tlsDir.API.TLS = true
	tlsDir.API.TLSCertFile, tlsDir.API.TLSKeyFile = certDir, certDir
	for name, tc := range map[string]struct {
		cfg    config.Config
		tmpdir string
	}{
		"missing TMPDIR":    {missingTmp, filepath.Join(cwd, "not-mounted-yet")},
		"missing cert":      {tlsMissing, ""},
		"cert is directory": {tlsDir, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.tmpdir != "" {
				t.Setenv("TMPDIR", tc.tmpdir)
			}
			a, err := NewDaemon(context.Background(), tc.cfg, quiet)
			if err == nil {
				a.Close()
				t.Fatal("started")
			}
			if errors.Is(err, ErrConfig) {
				t.Errorf("%v is a config refusal; it should be retried", err)
			}
		})
	}
}
