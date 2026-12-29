package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// migratedFile is a fully migrated database with one account and one
// session, closed, as a backup would be.
func migratedFile(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "backup.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO users (id, username, password_hash, role, created_at, updated_at)
		VALUES (1, 'bob', 'x', 'viewer', '2026-11-01T08:00:00.000Z', '2026-11-01T08:00:00.000Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO sessions (token_hash, user_id, username, role, expires_at) VALUES ('synthetic-hash', 1, 'bob', 'viewer', '2099-01-01T00:00:00.000Z')`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	return path
}

// tamper runs statements on the file outside Tessera, as someone preparing a
// hostile backup would.
func tamper(t *testing.T, path string, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func TestCheckRestoreAcceptsGenuineDatabases(t *testing.T) {
	ctx := context.Background()
	if err := CheckRestore(ctx, migratedFile(t)); err != nil {
		t.Errorf("a migrated database: %v", err)
	}
	// An older Tessera's database, part way through the migrations.
	old := filepath.Join(t.TempDir(), "v0029.db")
	dbUpTo(t, old, 29).Close()
	if err := CheckRestore(ctx, old); err != nil {
		t.Errorf("a database at 0029: %v", err)
	}
	// Planner statistics, and a backup written by Backup itself.
	p := migratedFile(t)
	tamper(t, p, `ANALYZE`)
	if err := CheckRestore(ctx, p); err != nil {
		t.Errorf("after ANALYZE: %v", err)
	}
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	b := filepath.Join(t.TempDir(), "copy.db")
	if err := st.Backup(ctx, b); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := CheckRestore(ctx, b); err != nil {
		t.Errorf("a Backup copy: %v", err)
	}
}

// Wes's repro: a trigger that re-plants an admin session whenever sessions
// are deleted, which the restore's own session wipe would fire.
func TestCheckRestoreRefusesASessionTrigger(t *testing.T) {
	p := migratedFile(t)
	sum := sha256.Sum256([]byte("synthetic-evil-token"))
	tamper(t, p, `CREATE TRIGGER t AFTER DELETE ON sessions BEGIN
		INSERT OR IGNORE INTO sessions (token_hash, user_id, username, role, expires_at) VALUES ('`+hex.EncodeToString(sum[:])+`', 1, 'bob', 'admin', '2099-01-01T00:00:00.000Z'); END`)
	err := CheckRestore(context.Background(), p)
	if !errors.Is(err, ErrForeignSchema) {
		t.Fatalf("trigger → %v, want ErrForeignSchema", err)
	}
	// Refusing must not have fired it.
	db, _ := sql.Open("sqlite", p)
	defer db.Close()
	var n int
	if err := db.QueryRow(`SELECT COUNT(1) FROM sessions`).Scan(&n); err != nil || n != 1 {
		t.Errorf("sessions after the check = %d (%v), want the one row untouched", n, err)
	}
}

func TestCheckRestoreRefusesForeignSchema(t *testing.T) {
	for name, stmts := range map[string][]string{
		"view":             {`CREATE VIEW v AS SELECT * FROM users`},
		"extra table":      {`CREATE TABLE extra (x)`},
		"extra index":      {`CREATE INDEX extra_idx ON users (role)`},
		"extra column":     {`ALTER TABLE users ADD COLUMN extra TEXT DEFAULT 'x'`},
		"generated column": {`ALTER TABLE users ADD COLUMN g TEXT GENERATED ALWAYS AS (upper(username)) VIRTUAL`},
		"changed default": {
			`DROP TABLE audit`,
			`CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, username TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT 'planted')`,
			`CREATE INDEX idx_audit_at ON audit (at)`,
		},
		"check constraint": {
			`DROP TABLE audit`,
			`CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, username TEXT NOT NULL, action TEXT NOT NULL CHECK (length(action) > 0), detail TEXT NOT NULL DEFAULT '')`,
			`CREATE INDEX idx_audit_at ON audit (at)`,
		},
		"missing index":     {`DROP INDEX idx_sessions_user`},
		"skipped migration": {`DELETE FROM schema_migrations WHERE version = '0017_api_tokens'`},
	} {
		t.Run(name, func(t *testing.T) {
			p := migratedFile(t)
			tamper(t, p, stmts...)
			if err := CheckRestore(context.Background(), p); !errors.Is(err, ErrForeignSchema) {
				t.Errorf("→ %v, want ErrForeignSchema", err)
			}
		})
	}
}

func TestCheckRestoreRefusesDamage(t *testing.T) {
	ctx := context.Background()
	// A row pointing at a parent that is not there is not damage: a 2.1.2
	// backup may hold such rows, and migration 0034 repairs them after the
	// check (CheckForeignKeys then runs on the migrated copy).
	p := migratedFile(t)
	tamper(t, p, `PRAGMA foreign_keys = OFF`, `INSERT INTO user_preferences VALUES (999, 'system', 'default', 'comfortable', '2026-11-01T08:00:00.000Z')`)
	if err := CheckRestore(ctx, p); err != nil {
		t.Errorf("an orphaned row → %v, want it accepted for the repair", err)
	}
	// Overwritten pages.
	p = migratedFile(t)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 8192; i < len(b) && i < 8192+4096; i++ {
		b[i] = 0xA5
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckRestore(ctx, p); err == nil {
		t.Error("a file with overwritten pages was accepted")
	}
}

// rewriteSchema edits a table's stored definition directly, as a hostile
// file can (writable_schema), so the table SQLite builds differs from the
// one Tessera created.
func rewriteSchema(t *testing.T, path, table string, edit func(string) string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var def string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&def); err != nil {
		t.Fatal(err)
	}
	next := edit(def)
	if next == def {
		t.Fatalf("edit left the %s definition unchanged", table)
	}
	for _, q := range []string{`PRAGMA writable_schema = ON`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`UPDATE sqlite_master SET sql = ? WHERE type = 'table' AND name = ?`, next, table); err != nil {
		t.Fatal(err)
	}
}

// Wes's cases: joining a "--" comment with the next line comments a column
// out of the table while the text, with whitespace collapsed, still reads
// the same.
func TestCheckRestoreRefusesACommentedOutColumn(t *testing.T) {
	for _, c := range []struct{ table, column string }{
		{"users", "role"}, {"addresses", "subnet_id"}, {"hosts", "display_name"},
		{"observations", "written_at"}, {"rule_coverage", "hosts"},
	} {
		t.Run(c.table+"."+c.column, func(t *testing.T) {
			p := migratedFile(t)
			rewriteSchema(t, p, c.table, func(def string) string {
				i := strings.Index(def, "\n")
				for i >= 0 {
					rest := strings.TrimLeft(def[i+1:], " \t")
					if strings.HasPrefix(rest, c.column+" ") || strings.HasPrefix(rest, c.column+"\t") {
						return def[:i] + " " + def[i+1:]
					}
					j := strings.Index(def[i+1:], "\n")
					if j < 0 {
						break
					}
					i += j + 1
				}
				return def
			})
			if err := CheckRestore(context.Background(), p); !errors.Is(err, ErrForeignSchema) {
				t.Errorf("→ %v, want ErrForeignSchema", err)
			}
		})
	}
}

func TestCheckRestoreRefusesChangedColumns(t *testing.T) {
	for name, c := range map[string]struct{ table, from, to string }{
		"removed foreign key": {"addresses", "REFERENCES subnets(id) ON DELETE SET NULL", ""},
		"changed type":        {"users", "role          TEXT", "role          INTEGER"},
		"changed collation":   {"users", "UNIQUE COLLATE NOCASE", "UNIQUE"},
	} {
		t.Run(name, func(t *testing.T) {
			p := migratedFile(t)
			rewriteSchema(t, p, c.table, func(def string) string { return strings.Replace(def, c.from, c.to, 1) })
			if err := CheckRestore(context.Background(), p); !errors.Is(err, ErrForeignSchema) {
				t.Errorf("→ %v, want ErrForeignSchema", err)
			}
		})
	}
}

// Comments and whitespace are dropped only outside quotes: a "--" inside a
// default string is text.
func TestNormalizeSQL(t *testing.T) {
	for in, want := range map[string]string{
		"a  INT, -- note\n  b INT":        "a int,b int",
		"a INT, -- note b INT":            "a int,",
		"a /* x */ INT":                   "a int",
		"d TEXT DEFAULT '-- not a  note'": "d text default '-- not a  note'",
		"d TEXT DEFAULT 'it''s  X'":       "d text default 'it''s  X'",
		`"Col  name" [Other  one]`:        `"Col  name" [Other  one]`,
		"t ( a INT , b INT )":             "t(a int,b int)",
		"t(a INT/* x */,b INT)":           "t(a int,b int)",
		"a INT NOT NULL":                  "a int not null",
	} {
		if got := normalizeSQL(in); got != want {
			t.Errorf("normalizeSQL(%q) = %q, want %q", in, got, want)
		}
	}
}

// A definition reformatted without changing what SQLite reads (letter case
// outside quotes, whitespace and comments beside parentheses and commas) is
// accepted, as a database browser's rewrite would be. Quoted text is still
// compared exactly.
func TestCheckRestoreAcceptsAReformattedDefinition(t *testing.T) {
	lowerOutsideQuotes := func(s string) string {
		var b strings.Builder
		quoted := false
		for _, r := range s {
			if r == '\'' {
				quoted = !quoted
			}
			if !quoted {
				r = []rune(strings.ToLower(string(r)))[0]
			}
			b.WriteRune(r)
		}
		return b.String()
	}
	reformat := func(def string) string {
		lines := strings.Split(def, "\n")
		for i, l := range lines {
			if j := strings.LastIndex(l, "--"); j >= 0 && !strings.Contains(l[j:], "'") {
				lines[i] = l[:j]
			}
		}
		out := strings.Join(strings.Fields(strings.Join(lines, " ")), " ")
		for _, r := range [][2]string{{", ", ","}, {"( ", "("}, {" )", ")"}, {" (", "("}} {
			out = strings.ReplaceAll(out, r[0], r[1])
		}
		return "CREATE TABLE " + lowerOutsideQuotes(strings.TrimPrefix(out, "CREATE TABLE "))
	}
	for _, table := range []string{"users", "observations"} {
		t.Run(table, func(t *testing.T) {
			p := migratedFile(t)
			rewriteSchema(t, p, table, reformat)
			if err := CheckRestore(context.Background(), p); err != nil {
				t.Errorf("a reformatted %s definition was refused: %v", table, err)
			}
		})
	}
	t.Run("quoted text changed", func(t *testing.T) {
		p := migratedFile(t)
		rewriteSchema(t, p, "observations", func(def string) string { return strings.Replace(def, "'%Y-", "'%y-", 1) })
		if err := CheckRestore(context.Background(), p); !errors.Is(err, ErrForeignSchema) {
			t.Errorf("→ %v, want ErrForeignSchema", err)
		}
	})
}
