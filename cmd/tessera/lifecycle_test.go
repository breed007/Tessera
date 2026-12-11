package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// quietConfig writes a config that starts nothing that touches a network:
// every source, scanning and listening off, the API on loopback.
func quietConfig(t *testing.T, dir, dsn, addr string) string {
	t.Helper()
	yaml := `sensor: {enabled: false}
active_probe: {enabled: false, subnets: []}
unifi: {enabled: false}
proxmox: {enabled: false}
fingerbank: {enabled: false, mode: "off"}
dhcp: {enabled: false}
dns: {enabled: false}
api: {enabled: true, listen_addr: "` + addr + `"}
storage: {driver: sqlite, dsn: "` + dsn + `"}
`
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// lockedBuffer collects a child's output while it runs.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A restart from the UI replaces the process image in place: the same
// process keeps running and serving, so a service manager never sees it stop
// and its start limit cannot be reached by restarts an admin asks for.
func TestRestartInPlaceKeepsTheProcess(t *testing.T) {
	dir := t.TempDir()
	addr := freeAddr(t)
	cfg := quietConfig(t, dir, filepath.Join(dir, "t.db"), addr)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const token = "synthetic-test-token-0123456789"
	cmd := exec.Command(self, "run", "-config", cfg)
	cmd.Env = append(os.Environ(), "TESSERA_TEST_AS_CLI=1", "TESSERA_API_TOKEN="+token)
	var out lockedBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
		}
	})

	client := &http.Client{Timeout: 2 * time.Second}
	waitUp := func() {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			select {
			case err := <-exited:
				t.Fatalf("tessera exited (%v):\n%s", err, out.String())
			default:
			}
			if r, err := client.Get("http://" + addr + "/api/version"); err == nil {
				r.Body.Close()
				if r.StatusCode == 200 {
					return
				}
			}
		}
		t.Fatalf("tessera did not come up:\n%s", out.String())
	}
	waitUp()
	const restarts = 4
	for i := range restarts {
		req, _ := http.NewRequest("POST", "http://"+addr+"/api/restart", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("restart %d: %v", i+1, err)
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Fatalf("restart %d → %d", i+1, r.StatusCode)
		}
		// Wait for the old image to stop serving, then for the new one.
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if strings.Count(out.String(), "restarting in place") > i {
				break
			}
		}
		waitUp()
	}
	if n := strings.Count(out.String(), "restarting in place"); n != restarts {
		t.Errorf("restarted in place %d times, want %d:\n%s", n, restarts, out.String())
	}
	select {
	case err := <-exited:
		t.Fatalf("the process exited during restarts (%v)", err)
	default:
	}
}

// fixture reads an install as it stands: beside a first-run daemon it
// leaves the setup token, a staged restore and the database alone, and it
// refuses a database whose schema does not match this build.
func TestFixtureChangesNothing(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	st, err := sqlite.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	for name, body := range map[string]string{"setup-token": "synthetic-first-run-token\n", "tessera.db.restore": "staged"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := quietConfig(t, t.TempDir(), dsn, "127.0.0.1:0")
	before := dirHashes(t, dir)
	_ = captureStderr(t, func() {
		err = run([]string{"fixture", "-config", cfg, "-subject", "192.0.2.77", "-out", filepath.Join(t.TempDir(), "f.json")})
	})
	if err == nil {
		t.Fatal("fixture found an unknown subject")
	}
	if after := dirHashes(t, dir); after != before {
		t.Errorf("fixture changed the install:\nbefore %s\nafter  %s", before, after)
	}

	// A newer schema is refused, and so is an older one.
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES ('0999_from_the_future', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	_ = captureStderr(t, func() { err = run([]string{"fixture", "-config", cfg, "-subject", "192.0.2.77"}) })
	if err == nil || !errors.Is(err, sqlite.ErrNewerSchema) {
		t.Errorf("fixture on a newer schema → %v, want ErrNewerSchema", err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version IN ('0999_from_the_future', (SELECT MAX(version) FROM schema_migrations WHERE version != '0999_from_the_future'))`); err != nil {
		t.Fatal(err)
	}
	_ = captureStderr(t, func() { err = run([]string{"fixture", "-config", cfg, "-subject", "192.0.2.77"}) })
	if err == nil || !errors.Is(err, sqlite.ErrOlderSchema) {
		t.Errorf("fixture on an older schema → %v, want ErrOlderSchema", err)
	}
}

// demo seeds its own data directory and never the database a config names.
func TestDemoUsesItsOwnDataDirectory(t *testing.T) {
	dir := t.TempDir()
	install := filepath.Join(dir, "install", "tessera.db")
	cfg := quietConfig(t, dir, install, "127.0.0.1:0")
	data := filepath.Join(dir, "demo-data")
	var err error
	stdout := os.Stdout
	devnull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	os.Stdout = devnull
	_ = captureStderr(t, func() { err = run([]string{"demo", "-config", cfg, "-data", data}) })
	os.Stdout = stdout
	devnull.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(data, "tessera.db")); err != nil {
		t.Errorf("demo database not in its data directory: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(install)); !os.IsNotExist(err) {
		t.Errorf("demo touched the configured install directory (%v)", err)
	}
}

// configs/demo.yaml starts nothing that touches a network.
func TestDemoConfigIsQuiet(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "configs", "demo.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ActiveProbe.Enabled || cfg.Sensor.Enabled || cfg.UniFi.Enabled || cfg.Proxmox.Enabled || cfg.Fingerbank.Enabled || cfg.DHCP.Enabled || cfg.DNS.Enabled {
		t.Errorf("demo config enables a source: %+v", cfg)
	}
	if host, _, _ := net.SplitHostPort(cfg.API.ListenAddr); host != "127.0.0.1" {
		t.Errorf("demo config listens on %q, want loopback only", cfg.API.ListenAddr)
	}
}

// dirHashes is a summary of every file's size and content in dir.
func dirHashes(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s=%x ", e.Name(), sha256.Sum256(data))
	}
	return b.String()
}
