package app

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	orphanedDB(t, filepath.Join(dir, "tessera.db"))
	return dir
}

// orphanedDB writes such a database at path.
func orphanedDB(t *testing.T, path string) {
	t.Helper()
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
		// As 2.1.2 left it: no 0034, and no 0035 or its table.
		`DELETE FROM schema_migrations WHERE version IN ('0034_orphan_repair', '0035_compat')`,
		`DROP TABLE tessera_compat`,
		`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (7, 'synthetic-gone', 'x', 'viewer', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
		`INSERT INTO recovery_codes (user_id, code_hash) VALUES (7, 'synthetic-hash-1'), (7, 'synthetic-hash-2')`,
		`DELETE FROM users WHERE id = 7`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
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
				res, err := Migrate(context.Background(), cfg, log)
				if err != nil {
					t.Fatal(err)
				}
				r := res.Repair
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

// A 2.1.2 backup with orphaned rows restores: the integrity check passes,
// the staged copy is migrated (0034 repairs it, and says so), and only then
// are foreign keys checked (2.1.3 QA: it was refused as "damaged").
func TestRestoreRepairsAnOrphanedBackup(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 1)
	orphanedDB(t, dsn+".restore")
	if err := sqlite.CheckRestore(context.Background(), dsn+".restore"); err != nil {
		t.Fatalf("the upload check refused the backup: %v", err)
	}
	var buf bytes.Buffer
	applyPendingRestore(dsn, slog.New(slog.NewTextHandler(&buf, nil)))
	out := buf.String()
	if !strings.Contains(out, "database restored") {
		t.Fatalf("not restored:\n%s", out)
	}
	if !strings.Contains(out, "recovery_codes deleted 2") {
		t.Errorf("repair not logged:\n%s", out)
	}
	st, err := sqlite.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CheckForeignKeys(context.Background()); err != nil {
		t.Errorf("restored database: %v", err)
	}
}

// A migration SQLite rejects as SQL (one that cannot apply to this
// database) is a config refusal, exit 78; a full, read-only, busy or I/O
// failure is not, and is retried.
func TestMigrateFailureExitStatus(t *testing.T) {
	for code, permanent := range map[int]bool{1: true, 11: true, 17: true, 19: true, 26: true, 5: false, 8: false, 10: false, 13: false, 6: false} {
		err := migrateFailed(fmt.Errorf("store: apply migration 0099: %w", sqliteCode(code)))
		if errors.Is(err, ErrConfig) != permanent {
			t.Errorf("code %d: ErrConfig = %v, want %v", code, errors.Is(err, ErrConfig), permanent)
		}
	}
	if errors.Is(migrateFailed(context.Canceled), ErrConfig) {
		t.Error("a canceled migration is a config refusal")
	}

	// A real one: 0033 unrecorded on a database that has it, so it runs
	// again and SQLite says "duplicate column".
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
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version = '0033_two_step'`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	_, err = Migrate(context.Background(), daemonConfig(dir, "127.0.0.1:0"), quiet)
	if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "duplicate column") {
		t.Errorf("err = %v, want a config refusal for the duplicate column", err)
	}
}

type sqliteCode int

func (c sqliteCode) Error() string { return fmt.Sprintf("synthetic sqlite error %d", int(c)) }
func (c sqliteCode) Code() int     { return int(c) }
