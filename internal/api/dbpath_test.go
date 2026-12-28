package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// Backups, restores and the database size work on the file a DSN names,
// including a file: URI (2.1.3), not on the DSN text. An in-memory
// database has no file.
func TestDBPathResolvesFileURIs(t *testing.T) {
	for dsn, want := range map[string]string{
		"/var/lib/tessera/tessera.db":                         "/var/lib/tessera/tessera.db",
		"/var/lib/tessera/tessera.db?_pragma=foreign_keys(1)": "/var/lib/tessera/tessera.db",
		"file:/var/lib/tessera/tessera.db?_pragma=x(1)":       "/var/lib/tessera/tessera.db",
		"file:///var/lib/tessera/tessera.db":                  "/var/lib/tessera/tessera.db",
		":memory:":                                            "",
		"file::memory:?cache=shared&k=synthetic-secret":       "",
	} {
		if got := dbPath(dsn); got != want {
			t.Errorf("dbPath(%q) = %q, want %q", dsn, got, want)
		}
	}
}

// Settings shows an in-memory database as "in memory", never the DSN and
// its query; backup and restore say they are unavailable (2.1.3 QA).
func TestInMemoryDatabaseInSettings(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, "mem.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, _ := secret.New(secret.GenerateKey())
	for dsn, want := range map[string]string{
		"file::memory:?cache=shared&k=synthetic-secret":      `"database":"in memory"`,
		filepath.Join(dir, "mem.db") + "?k=synthetic-secret": `"database":"` + filepath.Join(dir, "mem.db") + `"`,
	} {
		srv := New(Options{
			ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: account.NewManager(st),
			Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st,
			DataDir: dir, DSN: dsn,
		})
		ts := httptest.NewServer(srv.routes())
		code, body := u7Do(t, ts, testToken, "", http.MethodGet, "/api/settings", nil)
		if code != http.StatusOK || !strings.Contains(body, want) || strings.Contains(body, "synthetic-secret") {
			t.Errorf("%s: GET /api/settings = %d, want %s and no query; body has secret: %v", dsn, code, want, strings.Contains(body, "synthetic-secret"))
		}
		if strings.HasPrefix(dsn, "file::memory:") {
			if code, body := u7Do(t, ts, testToken, "", http.MethodGet, "/api/backup", nil); code != http.StatusServiceUnavailable || strings.Contains(body, "synthetic-secret") {
				t.Errorf("backup of an in-memory database = %d %s, want 503", code, body)
			}
		}
		ts.Close()
	}
}
