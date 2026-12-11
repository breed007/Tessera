package app

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/config"
)

// daemonConfig is a first-run install in dir with nothing that probes.
func daemonConfig(dir, addr string) config.Config {
	cfg := config.Default()
	cfg.Storage.Driver = "sqlite"
	cfg.Storage.DSN = filepath.Join(dir, "tessera.db")
	cfg.API.Enabled = true
	cfg.API.ListenAddr = addr
	cfg.API.RequireSetupToken = true
	cfg.ActiveProbe.Enabled = false
	cfg.Sensor.Enabled = false
	return cfg
}

// snapshot reads every file in dir.
func snapshot(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

func sameFiles(t *testing.T, before, after map[string][]byte) {
	t.Helper()
	for name, b := range before {
		if a, ok := after[name]; !ok || !bytes.Equal(a, b) {
			t.Errorf("%s changed or went missing", name)
		}
	}
	for name := range after {
		if _, ok := before[name]; !ok {
			t.Errorf("%s appeared", name)
		}
	}
}

// A second daemon on the same data directory stops before it touches it:
// the setup token the first one printed still works, the database and a
// staged restore are as they were.
func TestSecondDaemonLeavesTheDataDirectoryAlone(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := daemonConfig(dir, "127.0.0.1:0")
	first, err := NewDaemon(ctx, cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := os.Stat(filepath.Join(dir, "setup-token")); err != nil {
		t.Fatalf("first daemon wrote no setup token: %v", err)
	}
	tesseraDB(t, cfg.Storage.DSN+".restore", 2)
	before := snapshot(t, dir)

	second, err := NewDaemon(ctx, cfg, quiet)
	if err == nil {
		second.Close()
		t.Fatal("a second daemon on the same data directory started")
	}
	if !errors.Is(err, ErrInUse) {
		t.Errorf("second daemon → %v, want ErrInUse", err)
	}
	sameFiles(t, before, snapshot(t, dir))
}

// A daemon whose port is taken stops before it swaps in a staged restore,
// migrates or writes a setup token.
func TestDaemonOnATakenPortChangesNothing(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	dir := t.TempDir()
	cfg := daemonConfig(dir, held.Addr().String())
	tesseraDB(t, cfg.Storage.DSN, 3)
	tesseraDB(t, cfg.Storage.DSN+".restore", 5)
	before := snapshot(t, dir)

	a, err := NewDaemon(context.Background(), cfg, quiet)
	if err == nil {
		a.Close()
		t.Fatal("daemon started on a taken port")
	}
	if !errors.Is(err, ErrInUse) {
		t.Errorf("taken port → %v, want ErrInUse", err)
	}
	after := snapshot(t, dir)
	delete(after, lockFileName) // the empty lock file is the one thing created
	sameFiles(t, before, after)

	// Once the port is free, it starts and takes the bound socket.
	held.Close()
	a, err = NewDaemon(context.Background(), cfg, quiet)
	if err != nil {
		t.Fatalf("daemon on a free port: %v", err)
	}
	a.Close()
}

// The address saved in Settings overrides the file's, so that is the one
// checked before anything changes.
func TestDaemonChecksTheSavedListenAddress(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	dir := t.TempDir()
	cfg := daemonConfig(dir, "127.0.0.1:0")
	tesseraDB(t, cfg.Storage.DSN, 1)
	db, err := sql.Open("sqlite", cfg.Storage.DSN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO settings (key, value, updated_at) VALUES ('config', ?, '2026-12-01T00:00:00.000Z')`,
		`{"api_listen_addr":"`+held.Addr().String()+`"}`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if got := savedListenAddr(cfg); got != held.Addr().String() {
		t.Fatalf("savedListenAddr = %q, want the saved %q", got, held.Addr())
	}
	a, err := NewDaemon(context.Background(), cfg, quiet)
	if err == nil {
		a.Close()
		t.Fatal("daemon started though its saved address is taken")
	}
	if !errors.Is(err, ErrInUse) {
		t.Errorf("saved address taken → %v, want ErrInUse", err)
	}
}

// Migrate refuses to run under a daemon.
func TestMigrateWaitsForTheDaemon(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := daemonConfig(dir, "127.0.0.1:0")
	a, err := NewDaemon(ctx, cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, cfg, quiet); !errors.Is(err, ErrInUse) {
		t.Errorf("migrate under a daemon → %v, want ErrInUse", err)
	}
	a.Close()
	if err := Migrate(ctx, cfg, quiet); err != nil {
		t.Errorf("migrate after the daemon closed → %v", err)
	}
}

// A data directory that cannot be locked at all stops the start with
// ErrNoLock (exit 78, no restart loop) and a message that says what to fix.
func TestUnlockableDataDirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can create the lock file in a read-only directory")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_, err := NewDaemon(context.Background(), daemonConfig(dir, "127.0.0.1:0"), quiet)
	if !errors.Is(err, ErrNoLock) {
		t.Fatalf("read-only data directory → %v, want ErrNoLock", err)
	}
	if !strings.Contains(err.Error(), "supports locking") {
		t.Errorf("message does not say what to fix: %v", err)
	}
}

// After a restore, a taken address names Settings as its source.
func TestTakenPortSaysWhereTheAddressComesFrom(t *testing.T) {
	if msg := portInUse("127.0.0.1:1", true).Error(); !strings.Contains(msg, "Settings") || !strings.Contains(msg, ".prev") {
		t.Errorf("message from Settings: %q", msg)
	}
	if msg := portInUse("127.0.0.1:1", false).Error(); !strings.Contains(msg, "api.listen_addr") {
		t.Errorf("message from the file: %q", msg)
	}
}
