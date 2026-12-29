package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/breed007/Tessera/internal/store"
)

// before0034 is the migration set through 0033, the 2.1.2 schema.
func before0034(t *testing.T) fs.FS { return migrationsBefore(t, orphanRepairVersion) }

// migrationsBefore is the migration set up to, not including, version.
func migrationsBefore(t *testing.T, version string) fs.FS {
	t.Helper()
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	out := fstest.MapFS{}
	names, _ := fs.Glob(sub, "*.up.sql")
	for _, n := range names {
		if n >= version {
			continue
		}
		b, err := fs.ReadFile(sub, n)
		if err != nil {
			t.Fatal(err)
		}
		out[n] = &fstest.MapFile{Data: b}
	}
	return out
}

// legacyDB is a database at the 2.1.2 schema, opened the way 2.1.2's
// replaced connections were: foreign keys off.
func legacyDB(t *testing.T) (string, *sql.DB) { return legacyDBAt(t, before0034(t)) }

// legacyDBAt is a database migrated with migs, foreign keys off.
func legacyDBAt(t *testing.T, migs fs.FS) (string, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tessera.db")
	db, err := sql.Open("sqlite", path) // no _pragma: foreign keys off
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err := store.RunMigrations(context.Background(), db, migs); err != nil {
		t.Fatal(err)
	}
	return path, db
}

func mustExec(t *testing.T, db *sql.DB, stmts ...string) {
	t.Helper()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

const ts = "2026-01-01T00:00:00.000Z"

// seed fills a legacy database with valid rows, then deletes parents with
// foreign keys off so their children are orphaned, as on 2.1.2.
func seed(t *testing.T, db *sql.DB) {
	t.Helper()
	mustExec(t, db,
		`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
			(1, 'synthetic-admin', 'x', 'admin', '`+ts+`', '`+ts+`'),
			(2, 'synthetic-gone', 'x', 'viewer', '`+ts+`', '`+ts+`')`,
		`INSERT INTO recovery_codes (user_id, code_hash) VALUES (1, 'h1'), (2, 'h2'), (2, 'h3')`,
		`INSERT INTO user_preferences (user_id, appearance, text_size, density, updated_at) VALUES
			(1, 'dark', 'm', 'c', '`+ts+`'), (2, 'light', 'm', 'c', '`+ts+`')`,
		`INSERT INTO user_changes_seen (user_id, event_id, seen_at) VALUES (1, 5, '`+ts+`'), (2, 6, '`+ts+`')`,
		`INSERT INTO hosts (id, stable_id, first_seen, last_seen) VALUES
			(10, 'mac:00:00:5e:00:53:01', '`+ts+`', '`+ts+`'),
			(11, 'mac:00:00:5e:00:53:02', '`+ts+`', '`+ts+`')`,
		`INSERT INTO subnets (id, cidr, source, first_seen, last_seen) VALUES
			(20, '192.0.2.0/24', 'test', '`+ts+`', '`+ts+`'),
			(21, '198.51.100.0/24', 'test', '`+ts+`', '`+ts+`')`,
		`INSERT INTO addresses (id, ip, ip_version, subnet_id, host_id, state, first_seen, last_seen) VALUES
			(30, '192.0.2.10', 4, 20, 10, 'active', '`+ts+`', '`+ts+`'),
			(31, '198.51.100.11', 4, 21, 11, 'active', '`+ts+`', '`+ts+`')`,
		`INSERT INTO interfaces (host_id, mac) VALUES (10, '00:00:5e:00:53:01'), (11, '00:00:5e:00:53:02')`,
		`INSERT INTO services (host_id, address_id, proto, port, source, last_seen) VALUES
			(10, 30, 'tcp', 22, 'test', '`+ts+`'), (11, 31, 'tcp', 443, 'test', '`+ts+`')`,
		`INSERT INTO topology (host_id, switch, switch_port, source) VALUES (10, 'sw1', '1', 'test'), (11, 'sw1', '2', 'test')`,
		// A cascade chain the schema does not have: deleting an orphaned b
		// row must take its c rows with it.
		`CREATE TABLE t_a (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE t_b (id INTEGER PRIMARY KEY, a_id INTEGER REFERENCES t_a (id) ON DELETE CASCADE)`,
		`CREATE TABLE t_c (id INTEGER PRIMARY KEY, b_id INTEGER REFERENCES t_b (id) ON DELETE CASCADE)`,
		`INSERT INTO t_a (id) VALUES (1), (2)`,
		`INSERT INTO t_b (id, a_id) VALUES (1, 1), (2, 2)`,
		`INSERT INTO t_c (id, b_id) VALUES (1, 1), (2, 2), (3, 2)`,
		// NO ACTION is left, and SET DEFAULT applies the default.
		`CREATE TABLE t_keep (id INTEGER PRIMARY KEY, a_id INTEGER REFERENCES t_a (id))`,
		`CREATE TABLE t_dflt (id INTEGER PRIMARY KEY, a_id INTEGER DEFAULT 1 REFERENCES t_a (id) ON DELETE SET DEFAULT)`,
		`INSERT INTO t_keep (id, a_id) VALUES (1, 1), (2, 2)`,
		`INSERT INTO t_dflt (id, a_id) VALUES (1, 1), (2, 2)`,

		// Foreign keys are off on this connection: these leave orphans.
		`DELETE FROM users WHERE id = 2`,
		`DELETE FROM hosts WHERE id = 11`,
		`DELETE FROM subnets WHERE id = 21`,
		`DELETE FROM t_a WHERE id = 2`,
	)
}

func fkCheckCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	rows, err := db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
	}
	return n
}

// dump is every row of every table except schema_migrations, as text.
func dump(t *testing.T, db *sql.DB) map[string][]string {
	t.Helper()
	tables, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT IN ('schema_migrations', 'sqlite_sequence', 'tessera_compat') ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		_ = tables.Scan(&n)
		names = append(names, n)
	}
	tables.Close()
	out := map[string][]string{}
	for _, n := range names {
		rows, err := db.Query(`SELECT * FROM ` + quoteIdent(n) + ` ORDER BY rowid`)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			_ = rows.Scan(ptrs...)
			var b strings.Builder
			for _, v := range vals {
				b.WriteString(sqlText(v))
				b.WriteString("|")
			}
			out[n] = append(out[n], b.String())
		}
		rows.Close()
	}
	return out
}

func sqlText(v any) string {
	switch x := v.(type) {
	case nil:
		return "NULL"
	case []byte:
		return string(x)
	default:
		return fmt.Sprint(x)
	}
}

// Upgrading a 2.1.2 database with orphans repairs them by each constraint's
// own ON DELETE action, leaves NO ACTION violations, and touches nothing
// else.
func TestOrphanRepairOnUpgrade(t *testing.T) {
	path, legacy := legacyDB(t)
	seed(t, legacy)
	if n := fkCheckCount(t, legacy); n == 0 {
		t.Fatal("the seed left no orphans")
	}
	before := dump(t, legacy)
	_ = legacy.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := st.OrphanRepair()
	if !r.Ran {
		t.Fatal("0034 did not run")
	}
	wantDeleted := map[string]int{
		"recovery_codes": 2, "user_preferences": 1, "user_changes_seen": 1,
		"interfaces": 1, "services": 1, "topology": 1,
		"t_b": 1, "t_c": 2, // t_c by cascade from the orphaned t_b row
	}
	wantCleared := map[string]int{"addresses": 1, "t_dflt": 1} // address 31 lost both host_id and subnet_id: one row
	wantLeft := map[string]int{"t_keep": 1}
	if !reflect.DeepEqual(r.Deleted, wantDeleted) {
		t.Errorf("deleted = %v, want %v", r.Deleted, wantDeleted)
	}
	if !reflect.DeepEqual(r.Cleared, wantCleared) {
		t.Errorf("cleared = %v, want %v", r.Cleared, wantCleared)
	}
	if !reflect.DeepEqual(r.Left, wantLeft) {
		t.Errorf("left = %v, want %v", r.Left, wantLeft)
	}
	if r.Total() != 12 { // 10 deleted, 2 cleared
		t.Errorf("total = %d, want 12", r.Total())
	}

	// Only t_keep's NO ACTION row still violates its key.
	if n := fkCheckCount(t, st.db); n != 1 {
		t.Errorf("foreign_key_check reports %d rows, want 1 (t_keep)", n)
	}

	// Every row that violated nothing is as it was.
	after := dump(t, st.db)
	changed := map[string]bool{"recovery_codes": true, "user_preferences": true, "user_changes_seen": true,
		"interfaces": true, "services": true, "topology": true, "t_b": true, "t_c": true, "addresses": true, "t_dflt": true}
	for table, rows := range before {
		if changed[table] {
			continue
		}
		if !reflect.DeepEqual(after[table], rows) {
			t.Errorf("%s changed:\n  before %v\n  after  %v", table, rows, after[table])
		}
	}
	for table, keep := range map[string]int{
		"recovery_codes": 1, "user_preferences": 1, "user_changes_seen": 1, "interfaces": 1,
		"services": 1, "topology": 1, "t_b": 1, "t_c": 1, "addresses": 2, "t_dflt": 2,
	} {
		if got := len(after[table]); got != keep {
			t.Errorf("%s has %d rows, want %d", table, got, keep)
		}
	}
	for i, row := range before["addresses"] {
		if i == 0 && after["addresses"][0] != row {
			t.Errorf("valid address 30 changed: %s -> %s", row, after["addresses"][0])
		}
	}
	var host, subnet sql.NullInt64
	if err := st.db.QueryRow(`SELECT host_id, subnet_id FROM addresses WHERE id = 31`).Scan(&host, &subnet); err != nil || host.Valid || subnet.Valid {
		t.Errorf("address 31 host_id=%v subnet_id=%v (%v), want both NULL", host, subnet, err)
	}
	var dflt int
	if err := st.db.QueryRow(`SELECT a_id FROM t_dflt WHERE id = 2`).Scan(&dflt); err != nil || dflt != 1 {
		t.Errorf("t_dflt 2 a_id = %d (%v), want the default 1", dflt, err)
	}

	// Running Migrate again does nothing: 0034 is recorded.
	snapshot := dump(t, st.db)
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st.OrphanRepair().Ran {
		t.Error("0034 ran twice")
	}
	if !reflect.DeepEqual(dump(t, st.db), snapshot) {
		t.Error("a second Migrate changed rows")
	}
}

// On a database with no orphans 0034 changes nothing.
func TestOrphanRepairCleanDatabase(t *testing.T) {
	path, legacy := legacyDB(t)
	mustExec(t, legacy,
		`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (1, 'synthetic-admin', 'x', 'admin', '`+ts+`', '`+ts+`')`,
		`INSERT INTO recovery_codes (user_id, code_hash) VALUES (1, 'h1')`,
		`INSERT INTO hosts (id, stable_id, first_seen, last_seen) VALUES (10, 'mac:00:00:5e:00:53:01', '`+ts+`', '`+ts+`')`,
		`INSERT INTO addresses (id, ip, ip_version, host_id, state, first_seen, last_seen) VALUES (30, '192.0.2.10', 4, 10, 'active', '`+ts+`', '`+ts+`')`,
	)
	before := dump(t, legacy)
	_ = legacy.Close()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := st.OrphanRepair()
	if !r.Ran || r.Total() != 0 || r.LeftTotal() != 0 || r.Summary() != "" {
		t.Errorf("repair on a clean database = %+v", r)
	}
	if !reflect.DeepEqual(dump(t, st.db), before) {
		t.Error("a clean database changed")
	}
}

// After the repair, a later migration that rebuilds a child table with
// foreign keys on (copying its rows into a new table) succeeds; on the
// orphaned 2.1.2 data it would fail.
func TestRebuildAfterRepair(t *testing.T) {
	rebuild := []string{
		`CREATE TABLE recovery_codes_new (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
			code_hash TEXT NOT NULL, used_at TEXT NOT NULL DEFAULT '')`,
		`INSERT INTO recovery_codes_new SELECT * FROM recovery_codes`,
		`DROP TABLE recovery_codes`,
		`ALTER TABLE recovery_codes_new RENAME TO recovery_codes`,
	}
	run := func(st *Store) error {
		tx, err := st.db.Begin()
		if err != nil {
			return err
		}
		for _, s := range rebuild {
			if _, err := tx.Exec(s); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		return tx.Commit()
	}
	open := func(path string) *Store {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}

	// Without the repair (0034 not run), the copy meets the orphans.
	path, legacy := legacyDB(t)
	seed(t, legacy)
	_ = legacy.Close()
	st := open(path)
	if err := run(st); err == nil {
		t.Error("the rebuild succeeded over orphaned rows; the test does not show the repair is needed")
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := run(st); err != nil {
		t.Errorf("rebuild after the repair: %v", err)
	}
	_ = st.Close()
}

// A database from 1.1.2 (through 0020) or 2.0.1 (through 0032) takes every
// later migration and ends with no violations.
func TestOrphanRepairFromOlderVersions(t *testing.T) {
	for release, next := range map[string]string{"1.1.2": "0021", "2.0.1": "0033"} {
		t.Run(release, func(t *testing.T) {
			path, db := legacyDBAt(t, migrationsBefore(t, next))
			mustExec(t, db,
				`INSERT INTO hosts (id, stable_id, first_seen, last_seen) VALUES (10, 'mac:00:00:5e:00:53:01', '`+ts+`', '`+ts+`')`,
				`INSERT INTO interfaces (host_id, mac) VALUES (10, '00:00:5e:00:53:01')`,
				`INSERT INTO addresses (id, ip, ip_version, host_id, state, first_seen, last_seen) VALUES (30, '192.0.2.10', 4, 10, 'active', '`+ts+`', '`+ts+`')`,
				`DELETE FROM hosts WHERE id = 10`,
			)
			_ = db.Close()
			st, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if err := st.Migrate(context.Background()); err != nil {
				t.Fatal(err)
			}
			r := st.OrphanRepair()
			if r.Deleted["interfaces"] != 1 || r.Cleared["addresses"] != 1 || r.LeftTotal() != 0 {
				t.Errorf("repair = %+v", r)
			}
			if n := fkCheckCount(t, st.db); n != 0 {
				t.Errorf("foreign_key_check reports %d rows", n)
			}
		})
	}
}

// CheckForeignKeys names what the repair could not remove, by table, and
// never as an integrity failure.
func TestCheckForeignKeysAfterRepair(t *testing.T) {
	path, legacy := legacyDB(t)
	seed(t, legacy) // includes a NO ACTION orphan in t_keep
	_ = legacy.Close()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	err = st.CheckForeignKeys(context.Background())
	if !errors.Is(err, ErrBrokenReferences) || errors.Is(err, ErrDamaged) {
		t.Fatalf("err = %v, want ErrBrokenReferences", err)
	}
	if !strings.Contains(err.Error(), "t_keep → t_a: 1") || strings.Contains(err.Error(), "integrity") {
		t.Errorf("message: %v", err)
	}
	if _, err := st.db.Exec(`DELETE FROM t_keep WHERE id = 2`); err != nil {
		t.Fatal(err)
	}
	if err := st.CheckForeignKeys(context.Background()); err != nil {
		t.Errorf("clean database: %v", err)
	}
}

// Any error but a constraint aborts the repair and the migration, and
// nothing it did is kept: not even an action SQLite had already rolled
// back by itself (as on a full disk), after which a statement would commit
// on its own.
func TestOrphanRepairAbortsOnOtherErrors(t *testing.T) {
	for name, mid := range map[string]func(ctx context.Context, tx *sql.Tx) error{
		"error": func(context.Context, *sql.Tx) error { return codeErr(13) }, // SQLITE_FULL
		"transaction rolled back": func(ctx context.Context, tx *sql.Tx) error {
			_, _ = tx.ExecContext(ctx, "ROLLBACK")
			return codeErr(13)
		},
		"constraint after rollback": func(ctx context.Context, tx *sql.Tx) error {
			_, _ = tx.ExecContext(ctx, "ROLLBACK")
			return codeErr(19) // looks like a constraint, but the transaction is gone
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, legacy := legacyDB(t)
			seed(t, legacy)
			before := dump(t, legacy)
			_ = legacy.Close()

			calls := 0
			prev := repairExec
			repairExec = func(ctx context.Context, tx *sql.Tx, stmt string, args ...any) (sql.Result, error) {
				calls++
				if calls == 4 { // a few actions in, as Wes saw at 1201 of 250k
					return nil, mid(ctx, tx)
				}
				return tx.ExecContext(ctx, stmt, args...)
			}
			t.Cleanup(func() { repairExec = prev })

			st, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if err := st.Migrate(context.Background()); err == nil {
				t.Fatal("Migrate succeeded past the injected error")
			}
			if after := dump(t, st.db); !reflect.DeepEqual(after, before) {
				t.Error("rows changed although the migration failed")
			}
			var n int
			_ = st.db.QueryRow(`SELECT COUNT(1) FROM schema_migrations WHERE version = ?`, orphanRepairVersion).Scan(&n)
			if n != 0 {
				t.Error("0034 recorded although it failed")
			}
		})
	}
}

// A constraint that refuses an action leaves that row and the repair goes
// on.
func TestOrphanRepairConstraintLeavesRow(t *testing.T) {
	path, legacy := legacyDB(t)
	mustExec(t, legacy,
		`CREATE TABLE t_p (id INTEGER PRIMARY KEY)`,
		`CREATE TABLE t_nn (id INTEGER PRIMARY KEY, p_id INTEGER NOT NULL REFERENCES t_p (id) ON DELETE SET NULL)`,
		`INSERT INTO t_p (id) VALUES (1)`,
		`INSERT INTO t_nn (id, p_id) VALUES (1, 1)`,
		`DELETE FROM t_p`,
		`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (2, 'synthetic-gone', 'x', 'viewer', '`+ts+`', '`+ts+`')`,
		`INSERT INTO recovery_codes (user_id, code_hash) VALUES (2, 'h')`,
		`DELETE FROM users`,
	)
	_ = legacy.Close()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := st.OrphanRepair()
	if r.Left["t_nn"] != 1 || r.Deleted["recovery_codes"] != 1 {
		t.Errorf("repair = %+v, want t_nn left and recovery_codes deleted", r)
	}
}

// codeErr is an error carrying a SQLite result code, as the driver's do.
type codeErr int

func (c codeErr) Error() string { return fmt.Sprintf("synthetic sqlite error %d", int(c)) }
func (c codeErr) Code() int     { return int(c) }
