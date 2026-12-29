package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/secret"
)

// lockFor takes the data directory lock for dir, as a start does, and
// releases it when the test ends.
func lockFor(t *testing.T, dir string) *os.File {
	t.Helper()
	f, err := lockDataDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// settledKeyClock makes the second look at a bad secret.key instant, and
// every file old enough to count as finished, so a stable bad file is
// refused without the test waiting.
func settledKeyClock(t *testing.T) {
	t.Helper()
	sleep, now := keySleep, keyNow
	keySleep = func(context.Context, time.Duration) error { return nil }
	keyNow = func() time.Time { return time.Now().Add(time.Hour) }
	t.Cleanup(func() { keySleep, keyNow = sleep, now })
}

// others lists dir's entries other than the lock file.
func others(dir string) []string {
	var out []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != lockFileName {
			out = append(out, e.Name())
		}
	}
	return out
}

// The key is only touched with the data directory lock held.
func TestMasterKeyNeedsTheLock(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadOrCreateMasterKey(context.Background(), dir, nil); err == nil {
		t.Fatal("created a key without the lock")
	}
	if left := others(dir); len(left) > 0 {
		t.Errorf("left %v", left)
	}
}

// secret.key is never written over (2.1.3 QA: a key that could not be read
// was replaced, and every stored secret was lost with it).
func TestMasterKeyFileIsNeverReplaced(t *testing.T) {
	settledKeyClock(t)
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
			_, err := loadOrCreateMasterKey(context.Background(), dir, lockFor(t, dir))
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
			if left := others(dir); len(left) != 1 {
				t.Errorf("left %v in the data directory", left)
			}
		})
	}
}

// secret.key that exists but is not a regular file is never replaced and
// never read as a key. A link to nothing may point into a mount that is not
// up yet (exit 1, retried); a directory or a FIFO is permanent (exit 78).
// Each ends at once: the dangling link used to loop forever.
func TestMasterKeyNotARegularFile(t *testing.T) {
	settledKeyClock(t)
	for name, tc := range map[string]struct {
		make    func(t *testing.T, dir, path string)
		refused bool
	}{
		"dangling symlink": {func(t *testing.T, dir, path string) {
			if err := os.Symlink(filepath.Join(dir, "secrets", "tessera.key"), path); err != nil {
				t.Fatal(err)
			}
		}, false},
		"directory": {func(t *testing.T, dir, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, true},
		"fifo": {func(t *testing.T, dir, path string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Skipf("mkfifo: %v", err)
			}
		}, true},
		"symlink to a directory": {func(t *testing.T, dir, path string) {
			if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(dir, "d"), path); err != nil {
				t.Fatal(err)
			}
		}, true},
		"symlink loop": {func(t *testing.T, dir, path string) {
			if err := os.Symlink(path, path); err != nil {
				t.Fatal(err)
			}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "secret.key")
			tc.make(t, dir, path)
			before, _ := os.Lstat(path)
			start := time.Now()
			_, err := loadOrCreateMasterKey(context.Background(), dir, lockFor(t, dir))
			if err == nil {
				t.Fatal("accepted")
			}
			if time.Since(start) > 2*time.Second {
				t.Errorf("took %v", time.Since(start))
			}
			if errors.Is(err, ErrConfig) != tc.refused {
				t.Errorf("ErrConfig = %v, want %v: %v", errors.Is(err, ErrConfig), tc.refused, err)
			}
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error does not name %s: %v", path, err)
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() {
				t.Errorf("secret.key was changed (%v)", err)
			}
			for _, n := range others(dir) {
				if strings.HasPrefix(n, keyTempPrefix) {
					t.Errorf("temporary file %s left behind", n)
				}
			}
		})
	}
}

// A symlink to a valid key is read through and left as it is.
func TestMasterKeySymlinkToValidKey(t *testing.T) {
	dir := t.TempDir()
	key := secret.GenerateKey()
	target := filepath.Join(dir, "elsewhere.key")
	if err := os.WriteFile(target, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "secret.key")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	got, err := loadOrCreateMasterKey(context.Background(), dir, lockFor(t, dir))
	if err != nil || got != key {
		t.Fatalf("load = %q, %v; want the linked key", got, err)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Error("the symbolic link was replaced")
	}
	if b, _ := os.ReadFile(target); string(b) != key+"\n" {
		t.Error("the linked key was rewritten")
	}
}

// A missing key is created 0600 by rename, so it needs no hard links (FAT32
// and exFAT have none); an existing valid one is used as it is.
func TestMasterKeyCreatedOnceAndKept(t *testing.T) {
	dir := t.TempDir()
	lock := lockFor(t, dir)
	path := filepath.Join(dir, "secret.key")
	key, err := loadOrCreateMasterKey(context.Background(), dir, lock)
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
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		t.Errorf("secret.key has %d links, want 1 (renamed, not linked)", st.Nlink)
	}
	if left := others(dir); len(left) != 1 {
		t.Errorf("temporary file left behind: %v", left)
	}
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil { // no trailing newline
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	again, err := loadOrCreateMasterKey(context.Background(), dir, lock)
	if err != nil || again != key {
		t.Fatalf("second load = %q, %v; want the same key", again, err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, before) {
		t.Error("an existing valid key was rewritten")
	}
}

// Starts racing on a missing key are serialized by the data directory lock
// and agree on one key.
func TestMasterKeyConcurrentCreate(t *testing.T) {
	dir := t.TempDir()
	keys := make([]string, 8)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var lock *os.File
			for deadline := time.Now().Add(10 * time.Second); ; {
				f, err := lockDataDir(dir)
				if err == nil {
					lock = f
					break
				}
				if !errors.Is(err, ErrInUse) || time.Now().After(deadline) {
					t.Error(err)
					return
				}
				time.Sleep(time.Millisecond)
			}
			defer lock.Close()
			k, err := loadOrCreateMasterKey(context.Background(), dir, lock)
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
	if left := others(dir); len(left) != 1 {
		t.Errorf("left %v in the data directory", left)
	}
}

// Temporary files a crash left while creating the key are removed at the
// next start: only regular files named exactly like them.
func TestMasterKeyLeftoversRemoved(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(".secret.key-123456")
	write(".secret.key-")     // no suffix: not ours
	write(".secret.key-12ab") // not the pattern
	write("secret.key.bak")   // an operator's copy
	outside := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, ".secret.key-999")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".secret.key-42"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateMasterKey(context.Background(), dir, lockFor(t, dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".secret.key-123456")); !os.IsNotExist(err) {
		t.Error("leftover temporary file not removed")
	}
	for _, keep := range []string{".secret.key-", ".secret.key-12ab", "secret.key.bak", ".secret.key-999", ".secret.key-42"} {
		if _, err := os.Lstat(filepath.Join(dir, keep)); err != nil {
			t.Errorf("%s was removed", keep)
		}
	}
	if b, _ := os.ReadFile(outside); string(b) != "keep" {
		t.Error("a symbolic link was followed")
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

// A bad secret.key that changes during the second look, or was modified
// moments ago, may still be being written: exit 1 so the start is retried,
// and the file is left alone. A shutdown during the wait ends it at once.
func TestMasterKeyStillBeingWritten(t *testing.T) {
	sleep, now := keySleep, keyNow
	t.Cleanup(func() { keySleep, keyNow = sleep, now })
	key := secret.GenerateKey()
	for name, tc := range map[string]struct {
		first  string
		during func(path string) // runs in place of the wait
		recent bool              // the file's mtime counts as recent
	}{
		"grows while read":    {key[:20], func(p string) { _ = os.WriteFile(p, []byte(key+"\n"), 0o600) }, false},
		"empty, then written": {"", func(p string) { _ = os.WriteFile(p, []byte(key), 0o600) }, false},
		"unchanged but fresh": {"not-a-key", func(string) {}, true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "secret.key")
			if err := os.WriteFile(path, []byte(tc.first), 0o600); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-time.Hour)
			_ = os.Chtimes(path, old, old)
			keySleep = func(context.Context, time.Duration) error { tc.during(path); return nil }
			keyNow = func() time.Time {
				if tc.recent {
					return old.Add(time.Second)
				}
				return time.Now()
			}
			_, err := loadOrCreateMasterKey(context.Background(), dir, lockFor(t, dir))
			if err == nil || errors.Is(err, ErrConfig) {
				t.Fatalf("err = %v, want a retried failure", err)
			}
			if !strings.Contains(err.Error(), "still being written") || !strings.Contains(err.Error(), path) {
				t.Errorf("message: %v", err)
			}
			for _, n := range others(dir) {
				if strings.HasPrefix(n, keyTempPrefix) {
					t.Errorf("temporary file %s left", n)
				}
			}
		})
	}

	t.Run("shutdown during the wait", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "secret.key")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		keySleep, keyNow = sleep, now
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		start := time.Now()
		_, err := loadOrCreateMasterKey(ctx, dir, lockFor(t, dir))
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
		if time.Since(start) > 500*time.Millisecond {
			t.Errorf("waited %v after the shutdown", time.Since(start))
		}
	})
}

// A start with TESSERA_SECRET_KEY set clears a crashed start's temporary
// key files too.
func TestKeyLeftoversRemovedWithEnvKey(t *testing.T) {
	dir := t.TempDir()
	leftover := filepath.Join(dir, ".secret.key-4242")
	if err := os.WriteFile(leftover, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := daemonConfig(dir, "127.0.0.1:0")
	cfg.Secrets.SecretKey = secret.GenerateKey()
	a, err := NewDaemon(context.Background(), cfg, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
		t.Error("leftover temporary key file survived a start with the env key")
	}
	if _, err := os.Stat(filepath.Join(dir, "secret.key")); !os.IsNotExist(err) {
		t.Error("a start with the env key wrote secret.key")
	}
}

// A bad secret.key whose modification time is in the future (restored from
// a host whose clock ran ahead) is stable, not still being written: it is
// refused rather than retried forever.
func TestMasterKeyFutureMtimeIsStable(t *testing.T) {
	sleep, now := keySleep, keyNow
	t.Cleanup(func() { keySleep, keyNow = sleep, now })
	keySleep = func(context.Context, time.Duration) error { return nil }
	keyNow = time.Now
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.key")
	if err := os.WriteFile(path, []byte("not-a-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(48 * time.Hour)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	_, err := loadOrCreateMasterKey(context.Background(), dir, lockFor(t, dir))
	if !errors.Is(err, ErrConfig) {
		t.Errorf("err = %v, want a refusal", err)
	}
}
