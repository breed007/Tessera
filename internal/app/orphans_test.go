package app

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/store/sqlite"
)

// orphanedInstall is a 2.1.2-style install: migrated through 0033 only (0034
// unrecorded), with a deleted user whose two recovery codes were left
// behind by a connection with foreign keys off.
func orphanedInstall(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "tessera.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	db, err := sql.Open("sqlite", path) // no pragmas: foreign keys off, as on 2.1.2's replaced connections
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, s := range []string{
		`DELETE FROM schema_migrations WHERE version = '0034_orphan_repair'`,
		`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (7, 'synthetic-gone', 'x', 'viewer', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO recovery_codes (user_id, code_hash) VALUES (7, 'synthetic-hash-1'), (7, 'synthetic-hash-2')`,
		`DELETE FROM users WHERE id = 7`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	return dir
}

// tessera migrate and a daemon start repair the orphans and log the counts,
// never a row's contents.
func TestOrphanRepairReported(t *testing.T) {
	for _, how := range []string{"migrate", "start"} {
		t.Run(how, func(t *testing.T) {
			dir := orphanedInstall(t)
			var buf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&buf, nil))
			cfg := daemonConfig(dir, "127.0.0.1:0")
			if how == "migrate" {
				r, err := Migrate(context.Background(), cfg, log)
				if err != nil {
					t.Fatal(err)
				}
				if r.Total() != 2 || r.Deleted["recovery_codes"] != 2 {
					t.Errorf("repair = %+v, want 2 recovery_codes deleted", r)
				}
			} else {
				a, err := NewDaemon(context.Background(), cfg, log)
				if err != nil {
					t.Fatal(err)
				}
				a.Close()
			}
			out := buf.String()
			if !strings.Contains(out, "level=INFO") || !strings.Contains(out, "rows=2") || !strings.Contains(out, "recovery_codes deleted 2") {
				t.Errorf("repair not logged with its counts:\n%s", out)
			}
			if strings.Contains(out, "synthetic-hash") || strings.Contains(out, "synthetic-gone") {
				t.Errorf("the log carries row contents:\n%s", out)
			}
		})
	}
}
