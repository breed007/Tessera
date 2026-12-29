package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

func TestOps(t *testing.T) {
	// A plain path, and one carrying a query the driver strips: backup and
	// restore work on the file either way.
	t.Run("path", func(t *testing.T) { testOps(t, "") })
	t.Run("path with query", func(t *testing.T) { testOps(t, "?_pragma=busy_timeout(5000)") })
}

func testOps(t *testing.T, query string) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "ops.db")
	dsn := path + query
	st, err := sqlite.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, _ := secret.New(secret.GenerateKey())
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: account.NewManager(st),
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st, DSN: dsn,
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)

	// Audit: creating a user records an entry.
	cu := authPost(t, ts.URL+"/api/users", map[string]any{"username": "bob", "password": "bobpass12", "role": "viewer"})
	cu.Body.Close()
	var audit struct {
		Entries []map[string]any `json:"entries"`
	}
	ar := authGet(t, ts.URL+"/api/audit")
	defer ar.Body.Close()
	if err := json.NewDecoder(ar.Body).Decode(&audit); err != nil {
		t.Fatal(err)
	}
	if len(audit.Entries) == 0 {
		t.Errorf("audit should have at least the user.create entry")
	}

	// Backup: streams a real SQLite file.
	br := authGet(t, ts.URL+"/api/backup")
	defer br.Body.Close()
	if br.StatusCode != 200 {
		t.Fatalf("backup → %d", br.StatusCode)
	}
	body, _ := io.ReadAll(br.Body)
	if len(body) < len(sqliteMagic) || string(body[:len(sqliteMagic)]) != sqliteMagic {
		t.Errorf("backup is not a SQLite file (header %q)", body[:min(16, len(body))])
	}

	// Restore: garbage is rejected.
	bad := authPostRaw(t, ts.URL+"/api/restore", []byte("not a database"))
	bad.Body.Close()
	if bad.StatusCode != 400 {
		t.Errorf("garbage restore → %d, want 400", bad.StatusCode)
	}
	// A SQLite-headed upload is staged (onRestart is nil here, so no restart).
	good := authPostRaw(t, ts.URL+"/api/restore", body)
	good.Body.Close()
	if good.StatusCode != 200 {
		t.Fatalf("valid restore → %d, want 200", good.StatusCode)
	}
	if _, err := os.Stat(path + ".restore"); err != nil {
		t.Errorf("restore should have staged %s.restore", path)
	}

	// The status reports it waiting, and canceling deletes it.
	var v struct {
		Status  *restorestatus.Status `json:"status"`
		Pending bool                  `json:"pending"`
	}
	sr := authGet(t, ts.URL+"/api/restore")
	if err := json.NewDecoder(sr.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	sr.Body.Close()
	if !v.Pending || v.Status == nil || v.Status.Outcome != restorestatus.Staged {
		t.Errorf("status after staging: %+v pending=%v", v.Status, v.Pending)
	}
	cancel := func() int {
		req, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/restore", nil)
		req.Header.Set("Authorization", "Bearer "+testToken)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if code := cancel(); code != 200 {
		t.Errorf("cancel → %d, want 200", code)
	}
	if _, err := os.Stat(path + ".restore"); !os.IsNotExist(err) {
		t.Error("cancel left the staged file")
	}
	if st, _ := restorestatus.Read(path); st.Outcome != restorestatus.Canceled {
		t.Errorf("status after cancel: %+v", st)
	}
	if code := cancel(); code != 404 {
		t.Errorf("cancel with nothing waiting → %d, want 404", code)
	}
}

func authPostRaw(t *testing.T, url string, body []byte) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// This start's restore outcome is served when the status file is missing
// or older than it, as a disk too full to save it leaves things.
func TestRestoreStatusFromMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ops.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := restorestatus.Write(path, restorestatus.Status{At: now.Add(-time.Minute), Outcome: restorestatus.Staged}); err != nil {
		t.Fatal(err)
	}
	mem := &restorestatus.Status{At: now, Outcome: restorestatus.WillRetry, Reason: "disk_full", Attempts: 1, Unsaved: true}
	cipher, _ := secret.New(secret.GenerateKey())
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: account.NewManager(st),
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st, DSN: path,
		RestoreOutcome: mem,
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	get := func() (v restoreStatusView) {
		r := authGet(t, ts.URL+"/api/restore")
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := get(); v.Status == nil || v.Status.Outcome != restorestatus.WillRetry || !v.Status.Unsaved {
		t.Errorf("stale file: served %+v, want this start's unsaved outcome", v.Status)
	}
	// A later write (a cancel, a new upload) wins over the start's outcome.
	if err := restorestatus.Write(path, restorestatus.Status{At: now.Add(time.Minute), Outcome: restorestatus.Canceled}); err != nil {
		t.Fatal(err)
	}
	if v := get(); v.Status == nil || v.Status.Outcome != restorestatus.Canceled || v.Status.Unsaved {
		t.Errorf("newer file: served %+v", v.Status)
	}
}

func TestUploadSpaceWords(t *testing.T) {
	dir := t.TempDir()
	got := uploadSpaceWords(dir, 3<<20, 1<<20)
	for _, want := range []string{"the server's disk is full", "needs about 3.0 MB free in " + dir, "about 3.0 MB more", "is free now", "Nothing was changed"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q missing from %q", want, got)
		}
	}
}
