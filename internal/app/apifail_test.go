package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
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
	cfg := daemonConfig(dir, "127.0.0.1:0")
	cfg.API.TLS = true
	cfg.API.TLSCertFile, cfg.API.TLSKeyFile = missing, missing
	a, err := NewDaemon(context.Background(), cfg, quiet)
	if err == nil {
		a.Close()
		t.Fatal("started with a missing certificate and key")
	}
	if errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "tls_cert_file") {
		t.Errorf("error should name the setting and be retried, not refused: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "secret.key")); !os.IsNotExist(err) {
		t.Error("a refused start wrote secret.key")
	}
}

// With only one of the two set, the API serves the self-signed certificate,
// as 2.1.2 did, and a warning names the setting that is missing. A value of
// only spaces counts as not set.
func TestTLSOneOfTwoWarnsAndSelfSigns(t *testing.T) {
	for name, tc := range map[string]struct{ cert, key, missing string }{
		"cert only":        {"/nonexistent/cert.pem", "", "api.tls_key_file"},
		"key only":         {"", "/nonexistent/key.pem", "api.tls_cert_file"},
		"cert, spaces key": {"/nonexistent/cert.pem", "   ", "api.tls_key_file"},
		"spaces cert, key": {"\t", "/nonexistent/key.pem", "api.tls_cert_file"},
		"spaces both":      {" ", " ", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := daemonConfig(dir, "127.0.0.1:0")
			cfg.API.TLS = true
			cfg.API.TLSCertFile, cfg.API.TLSKeyFile = tc.cert, tc.key
			var buf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&buf, nil))
			a, err := NewDaemon(context.Background(), cfg, log)
			if err != nil {
				t.Fatalf("NewDaemon: %v", err)
			}
			defer a.Close()
			out := buf.String() // newApp is done logging; Run has not started
			warned := strings.Contains(out, "level=WARN") && strings.Contains(out, "self-signed")
			if tc.missing == "" {
				if warned {
					t.Errorf("warned with neither file set:\n%s", out)
				}
			} else if !warned || !strings.Contains(out, "missing="+tc.missing) {
				t.Errorf("no warning naming %s:\n%s", tc.missing, out)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- a.Run(ctx) }()
			cert := filepath.Join(dir, "tls", "cert.pem")
			deadline := time.Now().Add(10 * time.Second)
			for {
				if _, err := os.Stat(cert); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Error("self-signed certificate not generated")
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Run = %v", err)
			}
		})
	}
}
