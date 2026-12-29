package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
	// A .prev that is gone is not pointed at.
	if err := restorestatus.Write(path, restorestatus.Status{At: now.Add(2 * time.Minute), Outcome: restorestatus.Restored, Previous: path + ".prev"}); err != nil {
		t.Fatal(err)
	}
	if v := get(); v.Status == nil || v.Status.Previous != "" || !v.Status.Superseded {
		t.Errorf("missing .prev: served %+v, want superseded", v.Status)
	}
	// With .prev still there, the status is served as saved.
	if err := os.WriteFile(path+".prev", []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := get(); v.Status == nil || v.Status.Previous != path+".prev" || v.Status.Superseded {
		t.Errorf("with .prev: served %+v", v.Status)
	}
}

func TestUploadSpaceWords(t *testing.T) {
	dir := t.TempDir()
	got := uploadSpaceWords(dir, 28<<20, 32<<20, true)
	for _, want := range []string{"needs about 56.0 MB free in " + dir, "28.0 MB to save it and about 28.0 MB more to apply it", "32.0 MB is free", "Free at least 24.0 MB more", "Nothing was changed"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q missing from %q", want, got)
		}
	}
}

// An upload that cannot be applied is refused before it is saved: one that
// declares more than the limit with 413, one the disk has no room to save
// and apply with 507. Either way nothing is staged or left half written.
func TestRestoreUploadRefusedUpFront(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ops.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	cipher, _ := secret.New(secret.GenerateKey())
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: account.NewManager(st),
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st, DSN: path,
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	br := authGet(t, ts.URL+"/api/backup")
	backup, err := io.ReadAll(br.Body)
	br.Body.Close()
	if err != nil || br.StatusCode != 200 {
		t.Fatalf("backup → %d %v", br.StatusCode, err)
	}
	send := func(body io.Reader, length int64) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/restore", body)
		req.ContentLength = length
		req.Header.Set("Authorization", "Bearer "+testToken)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(b)
	}
	leftovers := func() {
		t.Helper()
		m, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".tessera-tmp-upload-*"))
		if len(m) > 0 || exists(path+".restore") {
			t.Errorf("left behind: %v, staged %v", m, exists(path+".restore"))
		}
	}

	// Declares 3 GiB; the handler answers without reading a byte of the
	// body. Called directly: over a real connection the client may report
	// its own write error before it reads the early answer.
	req := httptest.NewRequest(http.MethodPost, "/api/restore", unreadBody{t})
	req.ContentLength = 3 << 30
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	srv.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "larger than the 2.0 GB") {
		t.Errorf("oversized → %d %s", rec.Code, rec.Body.String())
	}
	leftovers()
	var code int
	var body string

	size := int64(len(backup))
	orig := freeSpace
	t.Cleanup(func() { freeSpace = orig })
	// Room to save it but not to apply it.
	freeSpace = func(string) (int64, bool) { return size + size/2, true }
	code, body = send(bytes.NewReader(backup), size)
	if code != http.StatusInsufficientStorage || !strings.Contains(body, "to apply it at the restart") {
		t.Errorf("no room to apply → %d %s", code, body)
	}
	leftovers()
	// A body with no declared size is checked once it is saved.
	calls := 0
	freeSpace = func(string) (int64, bool) {
		calls++
		return size / 2, true
	}
	code, body = send(io.MultiReader(bytes.NewReader(backup)), -1)
	if code != http.StatusInsufficientStorage || calls == 0 {
		t.Errorf("chunked, no room → %d %s", code, body)
	}
	leftovers()
	// With room, it is staged.
	freeSpace = func(string) (int64, bool) { return 10 * size, true }
	if code, body = send(bytes.NewReader(backup), size); code != 200 {
		t.Errorf("with room → %d %s", code, body)
	}
}

// unreadBody fails the test if the handler reads it.
type unreadBody struct{ t *testing.T }

func (b unreadBody) Read([]byte) (int, error) {
	b.t.Error("the body of an oversized upload was read")
	return 0, io.EOF
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Only a .prev that is gone marks a restore superseded. One that cannot be
// checked (a permission problem, an I/O error) keeps the normal wording and
// is logged once, naming the file but not its directory.
func TestRestoreStatusPrevUnreadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ops.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := restorestatus.Write(path, restorestatus.Status{At: time.Now().UTC(), Outcome: restorestatus.Restored, Previous: path + ".prev"}); err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	cipher, _ := secret.New(secret.GenerateKey())
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: account.NewManager(st),
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st, DSN: path,
		Log: slog.New(slog.NewTextHandler(&logged, nil)),
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	orig := lstatPrev
	t.Cleanup(func() { lstatPrev = orig })
	get := func() restoreStatusView {
		var v restoreStatusView
		r := authGet(t, ts.URL+"/api/restore")
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, cause := range []error{syscall.EACCES, syscall.EIO} {
		lstatPrev = func(name string) (os.FileInfo, error) {
			return nil, &fs.PathError{Op: "lstat", Path: name, Err: cause}
		}
		for range 2 {
			if v := get(); v.Status == nil || v.Status.Superseded || v.Status.Previous != path+".prev" {
				t.Errorf("%v: served %+v, want the normal restored status", cause, v.Status)
			}
		}
	}
	out := logged.String()
	if n := strings.Count(out, "could not check the replaced database"); n != 1 {
		t.Errorf("warned %d times, want once:\n%s", n, out)
	}
	if !strings.Contains(out, "file=ops.db.prev") || strings.Contains(out, dir) {
		t.Errorf("the warning should name the file only:\n%s", out)
	}
	// Gone is still superseded.
	lstatPrev = func(name string) (os.FileInfo, error) {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrNotExist}
	}
	if v := get(); v.Status == nil || !v.Status.Superseded {
		t.Errorf("missing .prev: served %+v, want superseded", v.Status)
	}
}

// A backup whose oldest-reader marker names a newer version is refused at
// upload with both versions, and nothing is staged.
func TestRestoreRefusesANewerMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ops.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "newer.db")
	if err := st.Backup(context.Background(), backup); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", backup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE tessera_compat SET min_version = '9.0.0'`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	body, _ := os.ReadFile(backup)
	cipher, _ := secret.New(secret.GenerateKey())
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: account.NewManager(st),
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st, DSN: path,
		Version: "2.1.3",
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	r := authPostRaw(t, ts.URL+"/api/restore", body)
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != 400 || !strings.Contains(string(b), "needs Tessera 9.0.0 or later, and this is 2.1.3") {
		t.Errorf("newer marker → %d %s", r.StatusCode, b)
	}
	if exists(path + ".restore") {
		t.Error("staged anyway")
	}
}
