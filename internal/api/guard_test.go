package api

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// A logged-in admin's browser must not be usable by a page on another origin —
// including a same-site one (another port or sibling hostname), which the
// SameSite=Lax cookie alone lets through.
func TestCrossOriginWritesAreRefused(t *testing.T) {
	ts := authServer(t)
	admin := loginClient(t, ts.URL, "admin", "adminpass1")
	host := strings.TrimPrefix(ts.URL, "http://")

	post := func(origin, fwdHost string) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/users",
			strings.NewReader(`{"username":"mallory","password":"password123","role":"admin"}`))
		req.Header.Set("Content-Type", "text/plain") // the no-preflight kind
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if fwdHost != "" {
			req.Header.Set("X-Forwarded-Host", fwdHost)
		}
		r, err := admin.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}

	for _, origin := range []string{"http://evil.example", "http://127.0.0.1:1", "null"} {
		if got := post(origin, ""); got != http.StatusForbidden {
			t.Errorf("Origin %q: status %d, want 403", origin, got)
		}
	}
	if got := post("http://"+host, ""); got == http.StatusForbidden {
		t.Error("same-origin write refused")
	}
	if got := post("https://tessera.example", "tessera.example"); got == http.StatusForbidden {
		t.Error("write through a host-rewriting proxy refused")
	}
	// Behind a proxy that rewrites Host and forwards nothing, the browser's own
	// same-origin verdict still lets the UI work.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/users", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://tessera.example")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if r, err := admin.Do(req); err != nil {
		t.Fatal(err)
	} else if r.Body.Close(); r.StatusCode == http.StatusForbidden {
		t.Error("write the browser marked same-origin refused")
	}
	if got := post("", ""); got == http.StatusForbidden {
		t.Error("non-browser write (no Origin) refused")
	}
}

// One oversized unauthenticated body must be cut off, not buffered.
func TestRequestBodiesAreCapped(t *testing.T) {
	ts := authServer(t)
	big := `{"username":"` + strings.Repeat("a", 2*maxJSONBody) + `","password":"x"}`
	r, err := http.Post(ts.URL+"/api/login", "application/json", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Errorf("oversized login body: status %d, want 400", r.StatusCode)
	}
}

// Wrong setup tokens lock out for at most a minute: behind a shared proxy
// the lockout falls on the operator too.
func TestSetupThrottleCap(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	th := newSetupThrottle()
	th.now = func() time.Time { return now }
	for range 40 {
		th.fail("192.0.2.9")
	}
	if d := th.retryAfter("192.0.2.9"); d != setupMaxLockout {
		t.Errorf("setup lockout = %v, want the %v cap", d, setupMaxLockout)
	}
	if setupMaxLockout > time.Minute {
		t.Errorf("setup lockout cap %v is longer than a minute", setupMaxLockout)
	}
}

func TestLoginThrottle(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	th := newLoginThrottle()
	th.now = func() time.Time { return now }

	for range loginFreeFailures {
		th.fail("10.0.0.9")
	}
	if d := th.retryAfter("10.0.0.9"); d != 0 {
		t.Fatalf("locked out after only %d failures (%v)", loginFreeFailures, d)
	}
	th.fail("10.0.0.9")
	if d := th.retryAfter("10.0.0.9"); d != loginBaseLockout {
		t.Errorf("first lockout = %v, want %v", d, loginBaseLockout)
	}
	th.fail("10.0.0.9")
	if d := th.retryAfter("10.0.0.9"); d != 2*loginBaseLockout {
		t.Errorf("second lockout = %v, want %v", d, 2*loginBaseLockout)
	}
	for range 40 {
		th.fail("10.0.0.9")
	}
	if d := th.retryAfter("10.0.0.9"); d != loginMaxLockout {
		t.Errorf("lockout = %v, want the %v cap", d, loginMaxLockout)
	}
	if d := th.retryAfter("10.0.0.10"); d != 0 {
		t.Errorf("another client was locked out (%v)", d)
	}
	now = now.Add(loginMaxLockout + time.Second)
	if d := th.retryAfter("10.0.0.9"); d != 0 {
		t.Errorf("still locked after the lockout elapsed (%v)", d)
	}
	th.succeed("10.0.0.9")
	th.fail("10.0.0.9")
	if d := th.retryAfter("10.0.0.9"); d != 0 {
		t.Errorf("a success did not clear the record (%v)", d)
	}

	// The table is bounded.
	for i := range 2 * loginMaxClients {
		th.fail(fmt.Sprintf("client-%d", i))
	}
	if n := len(th.clients); n > loginMaxClients {
		t.Errorf("throttle table grew to %d entries", n)
	}
}

func TestLoginLocksOutOverHTTP(t *testing.T) {
	ts := authServer(t)
	try := func(pass string) int {
		body := fmt.Sprintf(`{"username":"admin","password":%q}`, pass)
		r, err := http.Post(ts.URL+"/api/login", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
		return r.StatusCode
	}
	for range loginFreeFailures + 1 {
		if got := try("wrong-password"); got != http.StatusUnauthorized {
			t.Fatalf("bad password: status %d, want 401", got)
		}
	}
	// Locked out now — even the right password waits.
	if got := try("adminpass1"); got != http.StatusTooManyRequests {
		t.Errorf("after repeated failures: status %d, want 429", got)
	}
}

// Concurrent first-run setup requests must produce exactly one admin.
func TestFirstRunSetupCreatesOneAdmin(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "setup.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	accounts := account.NewManager(st)
	cipher, _ := secret.New(secret.GenerateKey())
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Accounts: accounts, Settings: settings.New(st, cipher),
		EffectiveConfig: config.Default(), Store: st, FirstRun: true,
		Reconcile: func(context.Context) error { return nil },
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)

	const n = 12
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := fmt.Sprintf(`{"username":"admin%d","password":"password123"}`, i)
			r, err := http.Post(ts.URL+"/api/setup", "application/json", bytes.NewBufferString(body))
			if err != nil {
				return
			}
			r.Body.Close()
			codes[i] = r.StatusCode
		}()
	}
	wg.Wait()

	users, err := accounts.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 {
		t.Errorf("%d accounts created by concurrent setup, want 1 (statuses %v)", len(users), codes)
	}
}

// An empty settings body is every setting at its zero value. It must be refused
// rather than stored — stored, it rebinds the API to a random port on restart.
func TestEmptySettingsSaveIsRefused(t *testing.T) {
	ts := authServer(t)
	admin := loginClient(t, ts.URL, "admin", "adminpass1")
	for _, body := range []string{`{}`, `null`, `{"editable":{}}`} {
		req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/settings", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r, err := admin.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Errorf("PUT /api/settings %s: status %d, want 400", body, r.StatusCode)
		}
	}
}
