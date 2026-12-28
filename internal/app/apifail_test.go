package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An API server that fails after start stops the daemon with an error, so
// the process exits non-zero, instead of running on with no API (2.1.3 QA).
func TestRunStopsWhenAPIFails(t *testing.T) {
	dir := t.TempDir()
	cfg := daemonConfig(dir, "127.0.0.1:0")
	cfg.API.TLS = true
	// A file where the self-signed certificate's directory goes makes the
	// API fail once it starts serving.
	if err := os.WriteFile(filepath.Join(dir, "tls"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := NewDaemon(context.Background(), cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err = a.Run(ctx)
	var failed *apiFailed
	if !errors.As(err, &failed) {
		t.Fatalf("Run = %v, want the API failure", err)
	}
	if ctx.Err() != nil {
		t.Error("Run waited for the deadline instead of stopping on the API failure")
	}
}

// A signal still stops Run cleanly.
func TestRunStopsCleanlyOnCancel(t *testing.T) {
	a, err := NewDaemon(context.Background(), daemonConfig(t.TempDir(), "127.0.0.1:0"), quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	if err := a.Run(ctx); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}
}

// The operator's certificate and key are loaded before anything starts.
func TestTLSFilesCheckedAtStart(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.pem")
	for name, set := range map[string][2]string{
		"missing files": {missing, missing},
		"cert only":     {missing, ""},
		"key only":      {"", missing},
	} {
		cfg := daemonConfig(dir, "127.0.0.1:0")
		cfg.API.TLS = true
		cfg.API.TLSCertFile, cfg.API.TLSKeyFile = set[0], set[1]
		a, err := NewDaemon(context.Background(), cfg, quiet)
		if err == nil {
			a.Close()
			t.Errorf("%s: started", name)
			continue
		}
		if !strings.Contains(err.Error(), "tls_cert_file") {
			t.Errorf("%s: error does not name the setting: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "secret.key")); !os.IsNotExist(err) {
		t.Error("a refused start wrote secret.key")
	}
}
