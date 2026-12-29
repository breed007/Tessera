package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/breed007/Tessera/internal/secret"
)

// secret.key is never written over (2.1.3 QA: a key that could not be read
// was replaced, and every stored secret was lost with it).
func TestMasterKeyFileIsNeverReplaced(t *testing.T) {
	valid := secret.GenerateKey()
	for name, tc := range map[string]struct {
		body    string
		mode    os.FileMode
		refused bool // exit 78; otherwise a plain failure (exit 1)
	}{
		"empty":           {"", 0o600, true},
		"whitespace only": {" \n\t\n", 0o600, true},
		"malformed":       {"not-a-key\n", 0o600, true},
		"unreadable":      {valid + "\n", 0o200, false},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.mode&0o400 == 0 && os.Geteuid() == 0 {
				t.Skip("root reads a file whatever its mode")
			}
			dir := t.TempDir()
			path := filepath.Join(dir, "secret.key")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			_, err := loadOrCreateMasterKey(dir)
			if err == nil {
				t.Fatal("accepted")
			}
			if errors.Is(err, ErrConfig) != tc.refused {
				t.Errorf("ErrConfig = %v, want %v: %v", errors.Is(err, ErrConfig), tc.refused, err)
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error does not name %s: %v", path, err)
			}
			if tc.refused && !strings.Contains(err.Error(), "TESSERA_SECRET_KEY") {
				t.Errorf("error does not say how to recover: %v", err)
			}
			_ = os.Chmod(path, 0o600)
			if b, _ := os.ReadFile(path); string(b) != tc.body {
				t.Errorf("secret.key was changed to %q", b)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 1 {
				t.Errorf("left %v in the data directory", entries)
			}
		})
	}
}

// A missing key is created 0600; an existing valid one is used as it is.
func TestMasterKeyCreatedOnceAndKept(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.key")
	key, err := loadOrCreateMasterKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secret.New(key); err != nil {
		t.Errorf("generated key is not valid: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("secret.key mode = %o, want 600", fi.Mode().Perm())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary file left behind: %v", entries)
	}
	before, _ := os.ReadFile(path)
	// An existing key without a trailing newline stays exactly as written.
	if err := os.WriteFile(path, bytes.TrimSpace(before), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ = os.ReadFile(path)
	again, err := loadOrCreateMasterKey(dir)
	if err != nil || again != key {
		t.Fatalf("second load = %q, %v; want the same key", again, err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Error("an existing valid key was rewritten")
	}
}

// Starts racing on a missing key agree on one key.
func TestMasterKeyConcurrentCreate(t *testing.T) {
	dir := t.TempDir()
	keys := make([]string, 8)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, err := loadOrCreateMasterKey(dir)
			if err != nil {
				t.Error(err)
			}
			keys[i] = k
		}()
	}
	wg.Wait()
	for _, k := range keys[1:] {
		if k != keys[0] {
			t.Fatalf("racing starts got different keys: %q", keys)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("left %v in the data directory", entries)
	}
}

// A TMPDIR that is a file, a symlink loop or a path through a file is a
// refusal (exit 78): no retry fixes it. The message names the path.
func TestPermanentTMPDIRProblemsAreRefused(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	loop := filepath.Join(base, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"regular file":   file,
		"symlink loop":   loop,
		"through a file": filepath.Join(file, "tmp"),
	} {
		_, err := privateTempRoot(dir)
		if !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v is not a refusal", name, err)
		} else if !strings.Contains(err.Error(), filepath.Base(dir)) {
			t.Errorf("%s: error does not name the path: %v", name, err)
		}
	}
}
