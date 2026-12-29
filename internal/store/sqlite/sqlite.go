// Package sqlite implements the storage seam (store.Store) on pure-Go SQLite
// (modernc.org/sqlite — no cgo, so Tessera stays a single static binary).
package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing/fstest"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

//go:embed migrations/*.up.sql
var migrationsFS embed.FS

const rfc3339ms = "2006-01-02T15:04:05.000Z07:00"

// Store is the SQLite-backed implementation of store.Store.
type Store struct {
	db     *sql.DB
	repair OrphanRepair // what this Store's Migrate repaired (0034)
}

// Open opens (creating if needed) a SQLite database at dsn and configures the
// pragmas Tessera relies on: WAL for concurrent read during the reconcile
// write, enforced foreign keys, and a busy timeout so the append path and the
// reconcile transaction don't trip over each other under load.
func Open(dsn string) (*Store, error) {
	if err := CheckDSN(dsn); err != nil {
		return nil, err
	}
	// A file: URI gets the same owner-only modes as a plain path, unless
	// it opens read-only (nothing to create or change) or read-write
	// without create (SQLite must not find a file it would not make).
	if path, ok := DatabaseFile(dsn); ok {
		if mode := uriMode(dsn); mode == "" || mode == "rwc" || mode == "rw" {
			if err := restrictDBFiles(path, mode != "rw"); err != nil {
				return nil, fmt.Errorf("sqlite: set the mode of %q: %w", path, err)
			}
		}
	}
	db, err := sql.Open("sqlite", withPragmas(dsn))
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %q: %w", dsnPath(dsn), err)
	}
	// SQLite is single-writer; serialize writes and keep one long-lived conn pool.
	db.SetMaxOpenConns(1)
	// busy_timeout, foreign_keys and synchronous are per connection, so
	// withPragmas puts them in the DSN and the driver sets them on every
	// connection, busy_timeout first. Set here once, after journal_mode,
	// the first statement ran with no timeout and failed at once if another
	// connection held the lock. WAL is a property of the file and needs
	// setting only once.
	pragmas := []string{
		"PRAGMA journal_mode = WAL",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			// The first statement is where SQLite opens the file, so name
			// it: "unable to open database file" alone does not say which.
			return nil, fmt.Errorf("sqlite: %s: %s: %w", dsnPath(dsn), p, err)
		}
	}
	return &Store{db: db}, nil
}

// busyTimeoutPragma is the busy timeout Tessera asks for, in the form the
// driver's _pragma query parameter takes.
const busyTimeoutPragma = "busy_timeout(5000)"

// enforcedPragmas are set on every connection whatever the DSN says, as
// Open always set them: Tessera's schema relies on foreign keys.
var enforcedPragmas = []string{"foreign_keys(1)", "synchronous(NORMAL)"}

// withPragmas adds Tessera's per-connection pragmas to dsn as _pragma query
// parameters. The driver runs those as each connection opens, busy_timeout
// first, so they hold on every connection: database/sql replaces one whose
// query was interrupted (a canceled request), and a pragma set once with
// Exec after Open was missing from the replacement.
//
// A busy_timeout the DSN sets itself is kept and Tessera's is not added.
// foreign_keys and synchronous are Tessera's whatever the DSN says, as
// before: any the DSN sets are replaced.
func withPragmas(dsn string) string {
	base, query, _ := strings.Cut(dsn, "?")
	var kept []string
	userTimeout := false
	if query != "" {
		for _, kv := range strings.Split(query, "&") {
			k, v, _ := strings.Cut(kv, "=")
			dk, err1 := url.QueryUnescape(k)
			dv, err2 := url.QueryUnescape(v)
			if err1 == nil && err2 == nil && dk == "_pragma" {
				switch pragmaName(dv) {
				case "busy_timeout":
					userTimeout = true
				case "foreign_keys", "synchronous":
					continue
				}
			}
			kept = append(kept, kv)
		}
	}
	if !userTimeout {
		kept = append(kept, "_pragma="+busyTimeoutPragma)
	}
	for _, p := range enforcedPragmas {
		kept = append(kept, "_pragma="+p)
	}
	return base + "?" + strings.Join(kept, "&")
}

// pragmaName is the pragma a _pragma value sets: "busy_timeout" for
// "busy_timeout(5000)" or " BUSY_TIMEOUT = 5000".
func pragmaName(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if i := strings.IndexAny(v, "(= "); i >= 0 {
		v = v[:i]
	}
	return v
}

// dsnPath is the database file a DSN names, without the query a plain path
// or a file: URI may carry, or the DSN itself for an in-memory database.
func dsnPath(dsn string) string {
	if p, ok := DatabaseFile(dsn); ok {
		return p
	}
	return dsn
}

// Migrate applies the embedded schema migrations (§3).
func (s *Store) Migrate(ctx context.Context) error {
	sub, err := fs.Sub(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("sqlite: sub migrations fs: %w", err)
	}
	s.repair = OrphanRepair{}
	steps := map[string]store.Step{
		orphanRepairVersion: func(ctx context.Context, tx *sql.Tx) error {
			r, err := repairOrphans(ctx, tx)
			if err != nil {
				return err
			}
			s.repair = r
			return nil
		},
	}
	// The marker steps run after a migration's own step, in its transaction.
	for m, raise := range compatSteps() {
		if own := steps[m]; own != nil {
			steps[m] = func(ctx context.Context, tx *sql.Tx) error {
				if err := own(ctx, tx); err != nil {
					return err
				}
				return raise(ctx, tx)
			}
		} else {
			steps[m] = raise
		}
	}
	if err := store.RunMigrationsWithSteps(ctx, s.db, sub, steps); err != nil {
		s.repair = OrphanRepair{}
		return err
	}
	return s.scrubCollectorErrors(ctx)
}

func (s *Store) Close() error { return s.db.Close() }

// OrphanRepair is what the last Migrate's 0034 migration repaired; Ran is
// false when that Migrate did not apply 0034.
func (s *Store) OrphanRepair() OrphanRepair { return s.repair }

// AppliedMigrations counts the schema migrations recorded in this database. It
// errors on a file that has never been migrated, which is how a restore tells a
// Tessera database from any other SQLite file.
func (s *Store) AppliedMigrations(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM schema_migrations`).Scan(&n)
	return n, err
}

// ErrNotTessera means a file is a SQLite database but not one Tessera wrote:
// no recorded migrations, or no observation log.
var ErrNotTessera = errors.New("not a Tessera database")

// ErrNewerSchema means a database records migrations this build does not
// know: it was written by a newer version of Tessera.
var ErrNewerSchema = errors.New("written by a newer version of Tessera")

// CheckRestore reports whether the database at path is a Tessera database
// this build can take over: one with a migration history and an observation
// log, and no migration from a newer build. A newer database would be read
// with an older understanding of its tables, and migrating it cannot go
// backward, so it is refused before anything is replaced.
func CheckRestore(ctx context.Context, path string) error {
	return CheckRestoreFor(ctx, path, "")
}

// CheckRestoreFor is CheckRestore for the Tessera version that would run
// the restored file: a backup whose marker names a newer version is
// refused with a NeedsNewerError, which is also ErrNewerSchema. "" skips
// the marker and keeps only the other checks.
//
// A backup a newer version made without raising the marker (migrations
// this build does not know, none of them breaking) is still refused: this
// build can run such a database in place, but it cannot compare a
// backup's tables and triggers with a schema it does not know, and that
// comparison is what keeps a hostile file's trigger out.
func CheckRestoreFor(ctx context.Context, path, version string) error {
	// An uploaded file is hostile until proven otherwise: nothing in its
	// schema may run unsafe functions, and checking it writes nothing. The
	// pragmas go in the DSN, so the driver sets them on every connection
	// before anything reads the file.
	db, err := sql.Open("sqlite", fileURI(path, "_pragma=trusted_schema(0)&_pragma=query_only(1)"))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	st := &Store{db: db}
	_, unknown, err := st.InspectSchema(ctx)
	if err != nil {
		return err
	}
	if version != "" {
		c, ok, err := st.readCompat(ctx)
		if errors.Is(err, ErrBadMarker) {
			return fmt.Errorf("%w (%v)", ErrForeignSchema, err)
		}
		if err != nil {
			return err
		}
		if ok {
			if err := c.CheckCompat(version); err != nil {
				return err
			}
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("%w (it records migrations this version does not know: %s)", ErrNewerSchema, strings.Join(unknown, ", "))
	}
	// The schema is compared before anything reads the tables, so a check
	// constraint or other expression in a foreign definition never runs.
	if err := st.checkSchemaObjects(ctx); err != nil {
		return err
	}
	return st.checkIntegrity(ctx)
}

// ErrForeignSchema means a file's schema is not exactly the one Tessera's
// migrations create: an extra trigger, view, table, index or column, or a
// definition that differs. A trigger in a restored backup would outlive
// every check made on the rows (one could plant a session each time
// sessions are cleared), so anything Tessera did not create is refused.
var ErrForeignSchema = errors.New("its schema has objects or definitions Tessera did not create")

// ErrDamaged means a file failed SQLite's integrity check.
var ErrDamaged = errors.New("it is damaged")

// ErrBrokenReferences means rows refer to rows that do not exist, and the
// 0034 repair could not remove them: their constraint has no ON DELETE
// action to apply (NO ACTION or RESTRICT), or the action was refused.
var ErrBrokenReferences = errors.New("it has rows that refer to missing rows, which the repair cannot remove")

// schemaObject is one row of sqlite_master, compared on everything but the
// root page. sql is NULL for an index SQLite creates for a constraint.
type schemaObject struct {
	kind, name, table string
	sql               sql.NullString
}

func schemaObjects(ctx context.Context, db *sql.DB) (map[string]schemaObject, error) {
	rows, err := db.QueryContext(ctx, `SELECT type, name, tbl_name, sql FROM sqlite_master`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]schemaObject{}
	for rows.Next() {
		var o schemaObject
		if err := rows.Scan(&o.kind, &o.name, &o.table, &o.sql); err != nil {
			return nil, err
		}
		o.sql.String = normalizeSQL(o.sql.String)
		out[o.kind+" "+o.name] = o
	}
	return out, rows.Err()
}

// normalizeSQL removes SQL comments and collapses whitespace outside quoted
// text and identifiers, so two definitions compare equal only when SQLite
// reads them the same. Joining a "--" comment with the next line comments
// that line out, which a plain whitespace collapse would hide.
//
// Two differences SQLite does not see are also evened out, both outside
// quotes only: whitespace (or a comment) beside a parenthesis or comma, and
// the case of ASCII letters, since keywords, type names and unquoted
// identifiers are case-insensitive. A schema reformatted by a database
// browser then still compares equal; quoted text is compared exactly.
func normalizeSQL(q string) string {
	var b strings.Builder
	space := false
	var last byte
	tight := func(c byte) bool { return c == '(' || c == ')' || c == ',' }
	write := func(c byte) {
		b.WriteByte(c)
		last = c
	}
	emit := func(c byte) {
		if space && b.Len() > 0 && !tight(last) && !tight(c) {
			b.WriteByte(' ')
		}
		space = false
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		write(c)
	}
	for i := 0; i < len(q); i++ {
		c := q[i]
		switch {
		case c == '-' && i+1 < len(q) && q[i+1] == '-':
			for i < len(q) && q[i] != '\n' {
				i++
			}
			space = true
		case c == '/' && i+1 < len(q) && q[i+1] == '*':
			end := strings.Index(q[i+2:], "*/")
			if end < 0 {
				i = len(q)
			} else {
				i += 2 + end + 1
			}
			space = true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v':
			space = true
		case c == '\'' || c == '"' || c == '`' || c == '[':
			closer := c
			if c == '[' {
				closer = ']'
			}
			emit(c)
			for i++; i < len(q); i++ {
				write(q[i])
				if q[i] == closer {
					// A doubled quote is an escaped quote, not the end.
					if closer != ']' && i+1 < len(q) && q[i+1] == closer {
						i++
						write(q[i])
						continue
					}
					break
				}
			}
		default:
			emit(c)
		}
	}
	return b.String()
}

// tableShape describes a table as SQLite understands it: every column
// (name, declared type, not-null, default, primary key, hidden or
// generated), every foreign key with its actions, and every index with its
// columns, order, collation and uniqueness. It is compared besides the
// definition text, so no rewriting of the text can drop or change a column
// unnoticed.
func tableShape(ctx context.Context, db *sql.DB, table string) (string, error) {
	var b strings.Builder
	dump := func(q string, args ...any) error {
		rows, err := db.QueryContext(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		cols, err := rows.Columns()
		if err != nil {
			return err
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			for _, v := range vals {
				if bs, ok := v.([]byte); ok {
					v = string(bs)
				}
				fmt.Fprintf(&b, "%#v|", v)
			}
			b.WriteByte('\n')
		}
		return rows.Err()
	}
	// The declared type as written, without its letter case, which SQLite
	// ignores when it derives the column's affinity.
	if err := dump(`SELECT cid, name, lower(type), "notnull", dflt_value, pk, hidden FROM pragma_table_xinfo(?) ORDER BY cid`, table); err != nil {
		return "", err
	}
	b.WriteString("fk\n")
	if err := dump(`SELECT id, seq, "table", "from", "to", on_update, on_delete, match FROM pragma_foreign_key_list(?) ORDER BY id, seq`, table); err != nil {
		return "", err
	}
	rows, err := db.QueryContext(ctx, `SELECT name FROM pragma_index_list(?) ORDER BY name`, table)
	if err != nil {
		return "", err
	}
	var idx []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return "", err
		}
		idx = append(idx, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", err
	}
	b.WriteString("idx\n")
	if err := dump(`SELECT name, "unique", origin, partial FROM pragma_index_list(?) ORDER BY name`, table); err != nil {
		return "", err
	}
	for _, n := range idx {
		fmt.Fprintf(&b, "idx %s\n", n)
		// Collation names are case-insensitive too.
		if err := dump(`SELECT seqno, cid, name, "desc", lower(coll), key FROM pragma_index_xinfo(?) ORDER BY seqno`, n); err != nil {
			return "", err
		}
	}
	return b.String(), nil
}

// sqliteStatTables are the tables ANALYZE creates. They hold planner
// statistics only, so a file may carry them, but only in SQLite's own form.
var sqliteStatTables = map[string]string{
	"sqlite_stat1": "CREATE TABLE sqlite_stat1(tbl,idx,stat)",
	"sqlite_stat4": "CREATE TABLE sqlite_stat4(tbl,idx,neq,nlt,ndlt,sample)",
}

// checkSchemaObjects compares the file's schema with the one this build's
// migrations create for the migrations the file records. The history must
// be a prefix of this build's migrations, in order, as every Tessera
// database's is.
func (s *Store) checkSchemaObjects(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return err
	}
	var applied []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		applied = append(applied, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	names, err := fs.Glob(migrationsFS, "migrations/*.up.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	if len(applied) > len(names) {
		return fmt.Errorf("%w (more migrations than this build has)", ErrForeignSchema)
	}
	ref := fstest.MapFS{}
	for i, v := range applied {
		n := names[i]
		if strings.TrimSuffix(strings.TrimPrefix(n, "migrations/"), ".up.sql") != v {
			return fmt.Errorf("%w (its migration history skips or reorders migrations at %s)", ErrForeignSchema, v)
		}
		b, err := fs.ReadFile(migrationsFS, n)
		if err != nil {
			return err
		}
		ref[strings.TrimPrefix(n, "migrations/")] = &fstest.MapFile{Data: b}
	}
	refDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return err
	}
	defer refDB.Close()
	refDB.SetMaxOpenConns(1)
	refDB.SetMaxIdleConns(1)
	if err := store.RunMigrations(ctx, refDB, ref); err != nil {
		return fmt.Errorf("sqlite: build the reference schema: %w", err)
	}
	want, err := schemaObjects(ctx, refDB)
	if err != nil {
		return err
	}
	got, err := schemaObjects(ctx, s.db)
	if err != nil {
		return err
	}
	var diffs []string
	for k, o := range got {
		w, ok := want[k]
		switch {
		case !ok && o.kind == "table" && sqliteStatTables[o.name] != "" && o.sql.String == normalizeSQL(sqliteStatTables[o.name]):
			// planner statistics from ANALYZE
		case !ok:
			diffs = append(diffs, "unexpected "+k)
		case w != o:
			diffs = append(diffs, "changed "+k)
		}
	}
	for k := range want {
		if _, ok := got[k]; !ok {
			diffs = append(diffs, "missing "+k)
		}
	}
	// Same objects and text; now the structure SQLite actually built.
	if len(diffs) == 0 {
		for k, o := range want {
			if o.kind != "table" {
				continue
			}
			ws, err := tableShape(ctx, refDB, o.name)
			if err != nil {
				return err
			}
			gs, err := tableShape(ctx, s.db, o.name)
			if err != nil {
				return fmt.Errorf("%w (%s: %v)", ErrForeignSchema, k, err)
			}
			if ws != gs {
				diffs = append(diffs, "changed columns, keys or indexes of "+k)
			}
		}
	}
	if len(diffs) > 0 {
		sort.Strings(diffs)
		if len(diffs) > 5 {
			diffs = append(diffs[:5], fmt.Sprintf("and %d more", len(diffs)-5))
		}
		return fmt.Errorf("%w: %s", ErrForeignSchema, strings.Join(diffs, "; "))
	}
	return nil
}

// checkIntegrity runs SQLite's integrity check. Run only after
// checkSchemaObjects: integrity_check evaluates CHECK constraints.
//
// Foreign keys are not checked here. A backup from 2.1.2 or earlier may
// hold rows orphaned while foreign keys were off, which migration 0034
// repairs; CheckForeignKeys runs on the migrated copy instead.
func (s *Store) checkIntegrity(ctx context.Context) error {
	var res string
	if err := s.db.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&res); err != nil {
		return fmt.Errorf("%w (%v)", ErrDamaged, err)
	}
	if res != "ok" {
		return fmt.Errorf("%w (integrity check: %s)", ErrDamaged, res)
	}
	return nil
}

// CheckForeignKeys runs SQLite's foreign key check, for a restored copy
// after Migrate has repaired what it can. A violation left is
// ErrBrokenReferences, naming the tables (never row contents).
func (s *Store) CheckForeignKeys(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	tables := map[string]int{}
	for rows.Next() {
		var table, parent string
		var rowid sql.NullInt64
		var fkid int
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return err
		}
		tables[table+" → "+parent]++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(tables) == 0 {
		return nil
	}
	parts := make([]string, 0, len(tables))
	for k, n := range tables {
		parts = append(parts, fmt.Sprintf("%s: %d", k, n))
	}
	sort.Strings(parts)
	return fmt.Errorf("%w (%s)", ErrBrokenReferences, strings.Join(parts, ", "))
}

// InspectSchema reports how many migrations this database records and which of
// them this build does not know (a database written by a newer build). It
// returns ErrNotTessera for a file with no migrations or no observation log, so
// a stray SQLite file is never migrated from scratch and taken for an empty
// Tessera install. Read-only.
func (s *Store) InspectSchema(ctx context.Context) (applied int, unknown []string, err error) {
	var logs int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name IN ('schema_migrations', 'observations')`,
	).Scan(&logs); err != nil {
		return 0, nil, err
	}
	if logs != 2 {
		return 0, nil, ErrNotTessera
	}
	known := map[string]bool{}
	names, err := fs.Glob(migrationsFS, "migrations/*.up.sql")
	if err != nil {
		return 0, nil, err
	}
	for _, n := range names {
		known[strings.TrimSuffix(strings.TrimPrefix(n, "migrations/"), ".up.sql")] = true
	}
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM schema_migrations ORDER BY version`)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return 0, nil, err
		}
		applied++
		if !known[v] {
			unknown = append(unknown, v)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	if applied == 0 {
		return 0, nil, ErrNotTessera
	}
	return applied, unknown, nil
}

// ── ObservationLog ───────────────────────────────────────────────────────────

// Append writes one immutable observation and returns its assigned id.
func (s *Store) Append(ctx context.Context, obs observation.Observation) (int64, error) {
	if err := obs.Validate(); err != nil {
		return 0, err
	}
	var raw any
	if len(obs.Raw) > 0 {
		raw = string(obs.Raw)
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO observations
			(observed_at, source, collector_id, subject_type, subject, attribute, value, confidence, raw)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		obs.ObservedAt.UTC().Format(rfc3339ms),
		string(obs.Source), obs.CollectorID, string(obs.SubjectType),
		obs.Subject, string(obs.Attribute), obs.Value, obs.Confidence, raw,
	)
	if err != nil {
		return 0, fmt.Errorf("sqlite: append observation: %w", err)
	}
	return res.LastInsertId()
}

// AppendBatch inserts many observations in a single transaction. Invalid rows
// are skipped (logged by the caller's flush path) rather than failing the batch.
func (s *Store) AppendBatch(ctx context.Context, batch []observation.Observation) error {
	if len(batch) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin batch: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO observations
			(observed_at, source, collector_id, subject_type, subject, attribute, value, confidence, raw)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("sqlite: prepare batch: %w", err)
	}
	defer stmt.Close()
	for _, obs := range batch {
		if err := obs.Validate(); err != nil {
			continue // skip malformed rather than abort the batch
		}
		var raw any
		if len(obs.Raw) > 0 {
			raw = string(obs.Raw)
		}
		if _, err := stmt.ExecContext(ctx,
			obs.ObservedAt.UTC().Format(rfc3339ms), string(obs.Source), obs.CollectorID,
			string(obs.SubjectType), obs.Subject, string(obs.Attribute), obs.Value, obs.Confidence, raw,
		); err != nil {
			return fmt.Errorf("sqlite: batch insert: %w", err)
		}
	}
	return tx.Commit()
}

// Each streams observations in (observed_at, id) order — the canonical replay
// order used by the reconciler.
func (s *Store) Each(ctx context.Context, afterID int64, fn func(observation.Observation) error) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, observed_at, source, collector_id, subject_type, subject, attribute, value, confidence, raw
		FROM observations
		WHERE id > ?
		ORDER BY observed_at ASC, id ASC`, afterID)
	if err != nil {
		return fmt.Errorf("sqlite: query observations: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			obs       observation.Observation
			observed  string
			src, styp string
			attr      string
			raw       sql.NullString
		)
		if err := rows.Scan(&obs.ID, &observed, &src, &obs.CollectorID, &styp,
			&obs.Subject, &attr, &obs.Value, &obs.Confidence, &raw); err != nil {
			return fmt.Errorf("sqlite: scan observation: %w", err)
		}
		t, err := parseTime(observed)
		if err != nil {
			return err
		}
		obs.ObservedAt = t
		obs.Source = observation.Source(src)
		obs.SubjectType = observation.SubjectType(styp)
		obs.Attribute = observation.Attribute(attr)
		if raw.Valid {
			obs.Raw = []byte(raw.String)
		}
		if err := fn(obs); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *Store) CountObservations(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM observations`).Scan(&n)
	return n, err
}

// RecentObservations returns the newest observations first.
func (s *Store) RecentObservations(ctx context.Context, limit int) ([]observation.Observation, error) {
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, observed_at, source, collector_id, subject_type, subject, attribute, value, confidence, raw
		FROM observations ORDER BY observed_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("sqlite: recent observations: %w", err)
	}
	defer rows.Close()
	var out []observation.Observation
	for rows.Next() {
		var (
			obs            observation.Observation
			observed       string
			src, styp, att string
			raw            sql.NullString
		)
		if err := rows.Scan(&obs.ID, &observed, &src, &obs.CollectorID, &styp,
			&obs.Subject, &att, &obs.Value, &obs.Confidence, &raw); err != nil {
			return nil, err
		}
		obs.ObservedAt, _ = parseTime(observed)
		obs.Source = observation.Source(src)
		obs.SubjectType = observation.SubjectType(styp)
		obs.Attribute = observation.Attribute(att)
		if raw.Valid {
			obs.Raw = []byte(raw.String)
		}
		out = append(out, obs)
	}
	return out, rows.Err()
}

// QueryObservations returns a filtered, paginated page (newest first) and the
// total matching rows.
func (s *Store) QueryObservations(ctx context.Context, f store.ObservationFilter) ([]observation.Observation, int, error) {
	var where []string
	var args []any
	if f.Source != "" {
		where = append(where, "source = ?")
		args = append(args, f.Source)
	}
	if f.Attribute != "" {
		where = append(where, "attribute = ?")
		args = append(args, f.Attribute)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		where = append(where, "(subject LIKE ? OR value LIKE ?)")
		like := "%" + q + "%"
		args = append(args, like, like)
	}
	if c, a := excludeSubjects(f.ExcludeSubjects); c != "" {
		where = append(where, c)
		args = append(args, a...)
	}
	if f.UpToID > 0 {
		where = append(where, "id <= ?")
		args = append(args, f.UpToID)
	}
	// The spans go in an indexed temporary table on a connection of this
	// call's own, so each row is matched against its address's spans only.
	var db interface {
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
		QueryRowContext(context.Context, string, ...any) *sql.Row
	} = s.db
	if len(f.ExcludeSpans) > 0 {
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return nil, 0, fmt.Errorf("sqlite: observations connection: %w", err)
		}
		defer conn.Close()
		if err := loadSpans(ctx, conn, f.ExcludeSpans); err != nil {
			return nil, 0, err
		}
		defer conn.ExecContext(context.WithoutCancel(ctx), `DELETE FROM temp.foreign_spans`) //nolint:errcheck // emptied again before the next use
		db = conn
		where = append(where, `NOT EXISTS (SELECT 1 FROM temp.foreign_spans AS sp WHERE sp.ip = observations.subject
			AND sp.from_at <= observations.observed_at AND observations.observed_at < sp.to_at)`)
	}
	clause := ""
	if len(where) > 0 {
		clause = "WHERE " + strings.Join(where, " AND ")
	}

	var total int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(1) FROM observations "+clause, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("sqlite: count observations: %w", err)
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	rows, err := db.QueryContext(ctx, `
		SELECT id, observed_at, source, collector_id, subject_type, subject, attribute, value, confidence, raw
		FROM observations `+clause+` ORDER BY observed_at DESC, id DESC LIMIT ? OFFSET ?`,
		append(append([]any{}, args...), limit, offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("sqlite: query observations: %w", err)
	}
	defer rows.Close()
	var out []observation.Observation
	for rows.Next() {
		var (
			obs            observation.Observation
			observed       string
			src, styp, att string
			raw            sql.NullString
		)
		if err := rows.Scan(&obs.ID, &observed, &src, &obs.CollectorID, &styp,
			&obs.Subject, &att, &obs.Value, &obs.Confidence, &raw); err != nil {
			return nil, 0, err
		}
		obs.ObservedAt, _ = parseTime(observed)
		obs.Source = observation.Source(src)
		obs.SubjectType = observation.SubjectType(styp)
		obs.Attribute = observation.Attribute(att)
		if raw.Valid {
			obs.Raw = []byte(raw.String)
		}
		out = append(out, obs)
	}
	return out, total, rows.Err()
}

// ObservationFacets returns the distinct sources and attributes present.
// excludeSubjects is the WHERE condition leaving out rows about subjects, or
// whose value names one (an address bound to a MAC), with its arguments. The
// list travels as one JSON parameter: a viewer's hidden set can hold tens of
// thousands of subjects, past SQLite's limit on bound parameters.
func excludeSubjects(subjects []string) (string, []any) {
	if len(subjects) == 0 {
		return "", nil
	}
	list := jsonList(subjects)
	return "subject NOT IN (SELECT value FROM json_each(?)) AND value NOT IN (SELECT value FROM json_each(?))", []any{list, list}
}

// jsonList encodes vals as a JSON array for an IN (SELECT value FROM
// json_each(?)) list: one bound parameter however many values there are.
// SQLite caps bound parameters at 32766, and a hidden set or a merged
// device's subjects can pass that.
func jsonList(vals []string) string {
	if vals == nil {
		vals = []string{}
	}
	b, _ := json.Marshal(vals) // a []string always encodes
	return string(b)
}

// loadSpans fills the connection's temporary foreign_spans table with the
// spans to leave out: rows about each address recorded inside one of its
// spans (From inclusive, To exclusive, a zero From open to the past). The
// spans travel as one JSON parameter, because an address that changed hands
// often has many, and a clause per span would pass SQLite's limits on
// expression depth and bound parameters (2.0 B2 follow-up).
func loadSpans(ctx context.Context, conn *sql.Conn, spans map[string][]entity.Span) error {
	var rows [][3]string
	for ip, list := range spans {
		for _, sp := range list {
			from := ""
			if !sp.From.IsZero() {
				from = ft(sp.From)
			}
			rows = append(rows, [3]string{ip, from, ft(sp.To)})
		}
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("sqlite: foreign spans: %w", err)
	}
	for _, q := range []string{
		`CREATE TEMP TABLE IF NOT EXISTS foreign_spans (ip TEXT NOT NULL, from_at TEXT NOT NULL, to_at TEXT NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS temp.foreign_spans_ip ON foreign_spans (ip, from_at)`,
		`DELETE FROM temp.foreign_spans`,
	} {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("sqlite: foreign spans: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `INSERT INTO temp.foreign_spans (ip, from_at, to_at)
		SELECT value->>0, value->>1, value->>2 FROM json_each(?)`, string(b)); err != nil {
		return fmt.Errorf("sqlite: foreign spans: %w", err)
	}
	return nil
}

func (s *Store) ObservationFacets(ctx context.Context, exclude []string) ([]string, []string, error) {
	clause, args := excludeSubjects(exclude)
	if clause != "" {
		clause = " WHERE " + clause
	}
	distinct := func(col string) ([]string, error) {
		rows, err := s.db.QueryContext(ctx, "SELECT DISTINCT "+col+" FROM observations"+clause+" ORDER BY "+col, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, rows.Err()
	}
	sources, err := distinct("source")
	if err != nil {
		return nil, nil, fmt.Errorf("sqlite: distinct sources: %w", err)
	}
	attrs, err := distinct("attribute")
	if err != nil {
		return nil, nil, fmt.Errorf("sqlite: distinct attributes: %w", err)
	}
	return sources, attrs, nil
}

// RecentAddresses returns the distinct addresses observed since since: each
// address subject, and each address an ip_binding row binds a MAC to, with
// the MAC and the row's source. The read API matches them against hidden targets, for devices the
// entity layer has not been rebuilt with yet. It reads by the observed_at
// index.
func (s *Store) RecentAddresses(ctx context.Context, since time.Time) ([]store.AddressSighting, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT
			CASE WHEN attribute = ? THEN subject ELSE '' END,
			CASE WHEN attribute = ? THEN value ELSE subject END,
			CASE WHEN attribute = ? THEN source ELSE '' END
		FROM observations WHERE observed_at >= ? AND (subject_type IN ('ipv4', 'ipv6') OR attribute = ?)`,
		string(observation.AttrIPBinding), string(observation.AttrIPBinding), string(observation.AttrIPBinding), ft(since), string(observation.AttrIPBinding))
	if err != nil {
		return nil, fmt.Errorf("sqlite: recent addresses: %w", err)
	}
	defer rows.Close()
	var out []store.AddressSighting
	for rows.Next() {
		var a store.AddressSighting
		if err := rows.Scan(&a.MAC, &a.Addr, &a.Source); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RecentMACHostnames returns the distinct (MAC, host name) pairs recorded
// since since, by the observed_at index. The read API matches them against
// hidden host-name targets, for a device the entity layer does not have yet.
func (s *Store) RecentMACHostnames(ctx context.Context, since time.Time) ([]store.NameSighting, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT subject, value FROM observations
		WHERE observed_at >= ? AND attribute = ? AND subject_type = ?`,
		ft(since), string(observation.AttrHostname), string(observation.SubjectMAC))
	if err != nil {
		return nil, fmt.Errorf("sqlite: recent host names: %w", err)
	}
	defer rows.Close()
	var out []store.NameSighting
	for rows.Next() {
		var n store.NameSighting
		if err := rows.Scan(&n.MAC, &n.Name); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// LastObservationID returns the newest row's id, or 0 for an empty log.
func (s *Store) LastObservationID(ctx context.Context) (int64, error) {
	var id int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM observations`).Scan(&id); err != nil {
		return 0, fmt.Errorf("sqlite: last observation id: %w", err)
	}
	return id, nil
}

// HostnamesFor returns the distinct hostnames observed for subjects. Unlike
// ForSubjects it reads only the hostname rows, each by the (subject,
// attribute) index, so a viewer's read with many hidden devices does not
// load their whole history.
func (s *Store) HostnamesFor(ctx context.Context, subjects []string) ([]string, error) {
	if len(subjects) == 0 {
		return nil, nil
	}
	args := []any{string(observation.AttrHostname), jsonList(subjects)}
	q := `SELECT DISTINCT value FROM observations WHERE attribute = ? AND subject IN (SELECT value FROM json_each(?))`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: hostnames for subjects: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ForSubjects returns observations for the given subjects, newest first.
func (s *Store) ForSubjects(ctx context.Context, subjects []string) ([]observation.Observation, error) {
	if len(subjects) == 0 {
		return nil, nil
	}
	args := []any{jsonList(subjects)}
	q := `SELECT id, observed_at, source, collector_id, subject_type, subject, attribute, value, confidence, raw
		FROM observations WHERE subject IN (SELECT value FROM json_each(?))
		ORDER BY observed_at DESC, id DESC`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: observations for subjects: %w", err)
	}
	defer rows.Close()

	var out []observation.Observation
	for rows.Next() {
		var (
			obs            observation.Observation
			observed       string
			src, styp, att string
			raw            sql.NullString
		)
		if err := rows.Scan(&obs.ID, &observed, &src, &obs.CollectorID, &styp,
			&obs.Subject, &att, &obs.Value, &obs.Confidence, &raw); err != nil {
			return nil, err
		}
		obs.ObservedAt, _ = parseTime(observed)
		obs.Source = observation.Source(src)
		obs.SubjectType = observation.SubjectType(styp)
		obs.Attribute = observation.Attribute(att)
		if raw.Valid {
			obs.Raw = []byte(raw.String)
		}
		out = append(out, obs)
	}
	return out, rows.Err()
}

// CompactLog removes observations that are neither the first nor the latest in
// their (source, subject, attribute, value) group. Keeping the earliest preserves
// first_seen; keeping the latest preserves last_seen, recency, and the winning
// value — so the reconciled output is unchanged while repeated poller re-emissions
// collapse to two rows.
func (s *Store) CompactLog(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM observations WHERE id IN (
			SELECT id FROM (
				SELECT id,
					ROW_NUMBER() OVER (PARTITION BY source, subject, attribute, value ORDER BY observed_at ASC, id ASC)  AS rn_first,
					ROW_NUMBER() OVER (PARTITION BY source, subject, attribute, value ORDER BY observed_at DESC, id DESC) AS rn_last
				FROM observations
			)
			WHERE rn_first > 1 AND rn_last > 1
		)`)
	if err != nil {
		return 0, fmt.Errorf("sqlite: compact log: %w", err)
	}
	return res.RowsAffected()
}

// ── EntityStore ──────────────────────────────────────────────────────────────

// ReplaceEntities atomically swaps the entire reconciled entity layer: truncate
// all entity tables, then insert the snapshot, in a single transaction. Readers
// never observe a torn state. This is the persistence half of "rebuildable by
// replaying the log from empty" (§3.3). IDs in the snapshot are honored so the
// reconciler's cross-table references (host_id, subnet_id, ...) hold.
func (s *Store) ReplaceEntities(ctx context.Context, snap entity.Snapshot) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin replace: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful Commit

	// Order matters for FK constraints on delete; children first.
	for _, t := range []string{"displaced_verdicts", "conflicts", "services", "topology", "addresses", "interfaces", "hosts", "subnets"} {
		if _, err := tx.ExecContext(ctx, "DELETE FROM "+t); err != nil {
			return fmt.Errorf("sqlite: clear %s: %w", t, err)
		}
	}

	for _, sn := range snap.Subnets {
		if _, err := tx.ExecContext(ctx, `INSERT INTO subnets
			(id, cidr, vlan_id, name, source, gateway, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			sn.ID, sn.CIDR, sn.VLANID, sn.Name, sn.Source, sn.Gateway,
			ft(sn.FirstSeen), ft(sn.LastSeen)); err != nil {
			return fmt.Errorf("sqlite: insert subnet: %w", err)
		}
	}
	for _, h := range snap.Hosts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO hosts
			(id, stable_id, display_name, device_class, os_guess, os_version, model, firmware, confidence,
			 device_class_by, device_class_rules, os_guess_by, os_guess_rules,
			 is_expected, ignored, tags, icon, notes, first_seen, last_seen, device_ids)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			h.ID, h.StableID, h.DisplayName, h.DeviceClass, h.OSGuess, h.OSVersion, h.Model, h.Firmware, h.Confidence,
			h.DeviceClassBy, strings.Join(h.DeviceClassRules, ","), h.OSGuessBy, strings.Join(h.OSGuessRules, ","),
			b2i(h.IsExpected), b2i(h.Ignored), strings.Join(h.Tags, ","), h.Icon, h.Notes, ft(h.FirstSeen), ft(h.LastSeen),
			strings.Join(h.DeviceIDs, ",")); err != nil {
			return fmt.Errorf("sqlite: insert host: %w", err)
		}
	}
	for _, i := range snap.Interfaces {
		if _, err := tx.ExecContext(ctx, `INSERT INTO interfaces
			(id, host_id, mac, oui_vendor, is_randomized) VALUES (?, ?, ?, ?, ?)`,
			i.ID, i.HostID, i.MAC, i.OUIVendor, b2i(i.IsRandomized)); err != nil {
			return fmt.Errorf("sqlite: insert interface: %w", err)
		}
	}
	for _, a := range snap.Addresses {
		if _, err := tx.ExecContext(ctx, `INSERT INTO addresses
			(id, ip, ip_version, subnet_id, mac, host_id, state, dhcp, first_seen, last_seen, foreign_spans)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ID, a.IP, a.IPVersion, a.SubnetID, a.MAC, a.HostID, string(a.State), a.DHCP,
			ft(a.FirstSeen), ft(a.LastSeen), formatSpans(a.Foreign)); err != nil {
			return fmt.Errorf("sqlite: insert address: %w", err)
		}
	}
	for _, sv := range snap.Services {
		if _, err := tx.ExecContext(ctx, `INSERT INTO services
			(id, host_id, address_id, proto, port, banner, source, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			sv.ID, sv.HostID, sv.AddressID, sv.Proto, sv.Port, sv.Banner, sv.Source,
			ft(sv.LastSeen)); err != nil {
			return fmt.Errorf("sqlite: insert service: %w", err)
		}
	}
	for _, tp := range snap.Topology {
		if _, err := tx.ExecContext(ctx, `INSERT INTO topology
			(id, host_id, switch, switch_port, speed, vlan, source) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			tp.ID, tp.HostID, tp.Switch, tp.SwitchPort, tp.Speed, tp.VLAN, tp.Source); err != nil {
			return fmt.Errorf("sqlite: insert topology: %w", err)
		}
	}
	for _, c := range snap.Conflicts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO conflicts
			(id, subject, attribute, value_a, source_a, count_a, last_seen_a, value_b, source_b, count_b, last_seen_b, opened_at, resolved, conf_a, conf_b)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			c.ID, c.Subject, c.Attribute, c.ValueA, c.SourceA, c.CountA, ft(c.LastSeenA),
			c.ValueB, c.SourceB, c.CountB, ft(c.LastSeenB),
			ft(c.OpenedAt), b2i(c.Resolved), c.ConfA, c.ConfB); err != nil {
			return fmt.Errorf("sqlite: insert conflict: %w", err)
		}
	}
	if err := insertDisplaced(ctx, tx, snap.Displaced); err != nil {
		return err
	}
	return tx.Commit()
}

// LoadEntities reads the full reconciled entity layer (used by the M6 query API
// and the demo). Slices come back in stable id order.
func (s *Store) LoadEntities(ctx context.Context) (entity.Snapshot, error) {
	var snap entity.Snapshot
	var err error
	if snap.Subnets, err = s.loadSubnets(ctx); err != nil {
		return snap, err
	}
	if snap.Hosts, err = s.loadHosts(ctx); err != nil {
		return snap, err
	}
	if snap.Interfaces, err = s.loadInterfaces(ctx); err != nil {
		return snap, err
	}
	if snap.Addresses, err = s.loadAddresses(ctx); err != nil {
		return snap, err
	}
	if snap.Services, err = s.loadServices(ctx); err != nil {
		return snap, err
	}
	if snap.Topology, err = s.loadTopology(ctx); err != nil {
		return snap, err
	}
	if snap.Conflicts, err = s.loadConflicts(ctx); err != nil {
		return snap, err
	}
	if snap.Displaced, err = s.loadDisplaced(ctx); err != nil {
		return snap, err
	}
	return snap, nil
}

func (s *Store) loadSubnets(ctx context.Context) ([]entity.Subnet, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, cidr, vlan_id, name, source, gateway, first_seen, last_seen FROM subnets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.Subnet
	for rows.Next() {
		var v entity.Subnet
		var vlan sql.NullInt64
		var fs, ls string
		if err := rows.Scan(&v.ID, &v.CIDR, &vlan, &v.Name, &v.Source, &v.Gateway, &fs, &ls); err != nil {
			return nil, err
		}
		v.VLANID = nullIntPtr(vlan)
		v.FirstSeen, _ = parseTime(fs)
		v.LastSeen, _ = parseTime(ls)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) loadHosts(ctx context.Context) ([]entity.Host, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, stable_id, display_name, device_class, os_guess, os_version, model, firmware, confidence,
		device_class_by, device_class_rules, os_guess_by, os_guess_rules,
		is_expected, ignored, tags, icon, notes, first_seen, last_seen, device_ids FROM hosts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.Host
	for rows.Next() {
		var v entity.Host
		var exp, ign int
		var fs, ls, tags, dcRules, osRules, ids string
		if err := rows.Scan(&v.ID, &v.StableID, &v.DisplayName, &v.DeviceClass, &v.OSGuess, &v.OSVersion, &v.Model, &v.Firmware, &v.Confidence,
			&v.DeviceClassBy, &dcRules, &v.OSGuessBy, &osRules,
			&exp, &ign, &tags, &v.Icon, &v.Notes, &fs, &ls, &ids); err != nil {
			return nil, err
		}
		if ids != "" {
			v.DeviceIDs = strings.Split(ids, ",")
		}
		if dcRules != "" {
			v.DeviceClassRules = strings.Split(dcRules, ",")
		}
		if osRules != "" {
			v.OSGuessRules = strings.Split(osRules, ",")
		}
		v.IsExpected = exp != 0
		v.Ignored = ign != 0
		if tags != "" {
			v.Tags = strings.Split(tags, ",")
		}
		v.FirstSeen, _ = parseTime(fs)
		v.LastSeen, _ = parseTime(ls)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) loadInterfaces(ctx context.Context) ([]entity.Interface, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, host_id, mac, oui_vendor, is_randomized FROM interfaces ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.Interface
	for rows.Next() {
		var v entity.Interface
		var rnd int
		if err := rows.Scan(&v.ID, &v.HostID, &v.MAC, &v.OUIVendor, &rnd); err != nil {
			return nil, err
		}
		v.IsRandomized = rnd != 0
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) loadAddresses(ctx context.Context) ([]entity.Address, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, ip, ip_version, subnet_id, mac, host_id, state, dhcp, first_seen, last_seen, foreign_spans FROM addresses ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.Address
	for rows.Next() {
		var v entity.Address
		var subnet, host sql.NullInt64
		var st, dhcp, fs, ls, foreign string
		if err := rows.Scan(&v.ID, &v.IP, &v.IPVersion, &subnet, &v.MAC, &host, &st, &dhcp, &fs, &ls, &foreign); err != nil {
			return nil, err
		}
		v.SubnetID = nullInt64Ptr(subnet)
		v.HostID = nullInt64Ptr(host)
		v.State = entity.AddressState(st)
		v.DHCP = dhcp
		v.FirstSeen, _ = parseTime(fs)
		v.LastSeen, _ = parseTime(ls)
		v.Foreign = parseSpans(foreign)
		out = append(out, v)
	}
	return out, rows.Err()
}

// formatSpans writes an address's foreign spans as "from,to;..." in Unix
// nanoseconds, from 0 for a span open toward the past (migration 0028).
func formatSpans(spans []entity.Span) string {
	parts := make([]string, 0, len(spans))
	for _, sp := range spans {
		var from int64
		if !sp.From.IsZero() {
			from = sp.From.UnixNano()
		}
		parts = append(parts, strconv.FormatInt(from, 10)+","+strconv.FormatInt(sp.To.UnixNano(), 10))
	}
	return strings.Join(parts, ";")
}

// parseSpans reads formatSpans' form; a malformed span is skipped.
func parseSpans(v string) []entity.Span {
	var out []entity.Span
	for _, part := range strings.Split(v, ";") {
		a, b, ok := strings.Cut(part, ",")
		from, err1 := strconv.ParseInt(a, 10, 64)
		to, err2 := strconv.ParseInt(b, 10, 64)
		if !ok || err1 != nil || err2 != nil {
			continue
		}
		sp := entity.Span{To: time.Unix(0, to).UTC()}
		if from != 0 {
			sp.From = time.Unix(0, from).UTC()
		}
		out = append(out, sp)
	}
	return out
}

func (s *Store) loadServices(ctx context.Context) ([]entity.Service, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, host_id, address_id, proto, port, banner, source, last_seen FROM services ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.Service
	for rows.Next() {
		var v entity.Service
		var host, addr sql.NullInt64
		var ls string
		if err := rows.Scan(&v.ID, &host, &addr, &v.Proto, &v.Port, &v.Banner, &v.Source, &ls); err != nil {
			return nil, err
		}
		v.HostID = nullInt64Ptr(host)
		v.AddressID = nullInt64Ptr(addr)
		v.LastSeen, _ = parseTime(ls)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) loadTopology(ctx context.Context) ([]entity.Topology, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, host_id, switch, switch_port, speed, vlan, source FROM topology ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.Topology
	for rows.Next() {
		var v entity.Topology
		var vlan sql.NullInt64
		if err := rows.Scan(&v.ID, &v.HostID, &v.Switch, &v.SwitchPort, &v.Speed, &vlan, &v.Source); err != nil {
			return nil, err
		}
		v.VLAN = nullIntPtr(vlan)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Store) loadConflicts(ctx context.Context) ([]entity.Conflict, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, subject, attribute, value_a, source_a, count_a, last_seen_a, value_b, source_b, count_b, last_seen_b, opened_at, resolved, conf_a, conf_b FROM conflicts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.Conflict
	for rows.Next() {
		var v entity.Conflict
		var res int
		var op, lsa, lsb string
		if err := rows.Scan(&v.ID, &v.Subject, &v.Attribute, &v.ValueA, &v.SourceA, &v.CountA, &lsa, &v.ValueB, &v.SourceB, &v.CountB, &lsb, &op, &res, &v.ConfA, &v.ConfB); err != nil {
			return nil, err
		}
		v.Resolved = res != 0
		v.OpenedAt, _ = parseTime(op)
		v.LastSeenA, _ = parseTime(lsa)
		v.LastSeenB, _ = parseTime(lsb)
		out = append(out, v)
	}
	return out, rows.Err()
}

// ── conflict resolutions (operator workflow state) ───────────────────────────

func (s *Store) ListResolutions(ctx context.Context) ([]entity.ConflictResolution, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT subject, attribute, chosen_value, chosen_source, note, resolved_at, resolved_by
		FROM conflict_resolutions ORDER BY resolved_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.ConflictResolution
	for rows.Next() {
		var r entity.ConflictResolution
		var at string
		if err := rows.Scan(&r.Subject, &r.Attribute, &r.ChosenValue, &r.ChosenSource, &r.Note, &at, &r.ResolvedBy); err != nil {
			return nil, err
		}
		r.ResolvedAt, _ = parseTime(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SetResolution(ctx context.Context, r entity.ConflictResolution) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO conflict_resolutions
		(subject, attribute, chosen_value, chosen_source, note, resolved_at, resolved_by)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(subject, attribute) DO UPDATE SET
			chosen_value=excluded.chosen_value, chosen_source=excluded.chosen_source,
			note=excluded.note, resolved_at=excluded.resolved_at, resolved_by=excluded.resolved_by`,
		r.Subject, r.Attribute, r.ChosenValue, r.ChosenSource, r.Note, ft(r.ResolvedAt), r.ResolvedBy)
	return err
}

func (s *Store) DeleteResolution(ctx context.Context, subject, attribute string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM conflict_resolutions WHERE subject=? AND attribute=?`, subject, attribute)
	return err
}

func (s *Store) ListSecuritySuppressions(ctx context.Context) ([]entity.SecuritySuppression, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT stable_id, proto, port, note, suppressed_at, suppressed_by, expires_at
		FROM security_suppressions ORDER BY suppressed_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.SecuritySuppression
	for rows.Next() {
		var sp entity.SecuritySuppression
		var at, exp string
		if err := rows.Scan(&sp.StableID, &sp.Proto, &sp.Port, &sp.Note, &at, &sp.SuppressedBy, &exp); err != nil {
			return nil, err
		}
		sp.SuppressedAt, _ = parseTime(at)
		if exp != "" {
			if t, err := parseTime(exp); err == nil {
				sp.ExpiresAt = &t
			}
		}
		out = append(out, sp)
	}
	return out, rows.Err()
}

func (s *Store) SetSecuritySuppression(ctx context.Context, sp entity.SecuritySuppression) error {
	exp := ""
	if sp.ExpiresAt != nil {
		exp = ft(*sp.ExpiresAt)
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO security_suppressions
		(stable_id, proto, port, note, suppressed_at, suppressed_by, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(stable_id, proto, port) DO UPDATE SET
			note=excluded.note, suppressed_at=excluded.suppressed_at, suppressed_by=excluded.suppressed_by,
			expires_at=excluded.expires_at`,
		sp.StableID, sp.Proto, sp.Port, sp.Note, ft(sp.SuppressedAt), sp.SuppressedBy, exp)
	return err
}

func (s *Store) DeleteSecuritySuppression(ctx context.Context, stableID, proto string, port int) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM security_suppressions WHERE stable_id=? AND proto=? AND port=?`, stableID, proto, port)
	return err
}

// ForgetSubjects deletes the log observations for the given subjects plus the
// host's workflow state (conflict resolutions, security suppressions), in one
// transaction. Returns the number of observations removed.
func (s *Store) ForgetSubjects(ctx context.Context, stableID string, subjects []string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after a successful commit

	var removed int64
	if len(subjects) > 0 {
		res, err := tx.ExecContext(ctx, `DELETE FROM observations WHERE subject IN (SELECT value FROM json_each(?))`, jsonList(subjects))
		if err != nil {
			return 0, fmt.Errorf("sqlite: forget observations: %w", err)
		}
		removed, _ = res.RowsAffected()
	}
	if stableID != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM conflict_resolutions WHERE subject=?`, stableID); err != nil {
			return 0, fmt.Errorf("sqlite: forget resolutions: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM security_suppressions WHERE stable_id=?`, stableID); err != nil {
			return 0, fmt.Errorf("sqlite: forget suppressions: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM availability_events WHERE stable_id=?`, stableID); err != nil {
			return 0, fmt.Errorf("sqlite: forget availability: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM host_merges WHERE secondary=? OR primary_id=?`, stableID, stableID); err != nil {
			return 0, fmt.Errorf("sqlite: forget merges: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM events WHERE stable_id=?`, stableID); err != nil {
			return 0, fmt.Errorf("sqlite: forget events: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return removed, nil
}

// ListMerges returns all host-merge links.
func (s *Store) ListMerges(ctx context.Context) ([]entity.HostMerge, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT secondary, primary_id, created_at, created_by FROM host_merges ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.HostMerge
	for rows.Next() {
		var m entity.HostMerge
		var at string
		if err := rows.Scan(&m.Secondary, &m.Primary, &at, &m.CreatedBy); err != nil {
			return nil, err
		}
		m.CreatedAt, _ = parseTime(at)
		out = append(out, m)
	}
	return out, rows.Err()
}

// SetMerge upserts a merge link.
func (s *Store) SetMerge(ctx context.Context, m entity.HostMerge) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO host_merges (secondary, primary_id, created_at, created_by)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(secondary) DO UPDATE SET primary_id=excluded.primary_id, created_at=excluded.created_at, created_by=excluded.created_by`,
		m.Secondary, m.Primary, ft(m.CreatedAt), m.CreatedBy)
	return err
}

// DeleteMerge removes a merge link (split).
func (s *Store) DeleteMerge(ctx context.Context, secondary string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM host_merges WHERE secondary=?`, secondary)
	return err
}

// ListPrecedence returns all source-precedence rules.
func (s *Store) ListPrecedence(ctx context.Context) ([]entity.SourcePrecedence, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT attribute, source, created_at, created_by FROM source_precedence ORDER BY attribute`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.SourcePrecedence
	for rows.Next() {
		var p entity.SourcePrecedence
		var at string
		if err := rows.Scan(&p.Attribute, &p.Source, &at, &p.CreatedBy); err != nil {
			return nil, err
		}
		p.CreatedAt, _ = parseTime(at)
		out = append(out, p)
	}
	return out, rows.Err()
}

// SetPrecedence upserts a precedence rule.
func (s *Store) SetPrecedence(ctx context.Context, p entity.SourcePrecedence) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO source_precedence (attribute, source, created_at, created_by)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(attribute) DO UPDATE SET source=excluded.source, created_at=excluded.created_at, created_by=excluded.created_by`,
		p.Attribute, p.Source, ft(p.CreatedAt), p.CreatedBy)
	return err
}

// DeletePrecedence clears a precedence rule.
func (s *Store) DeletePrecedence(ctx context.Context, attribute string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM source_precedence WHERE attribute=?`, attribute)
	return err
}

// DeleteObservation removes one observation row by id.
func (s *Store) DeleteObservation(ctx context.Context, id int64) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM observations WHERE id=?`, id)
	if err != nil {
		return 0, fmt.Errorf("sqlite: delete observation: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// DeleteObservations removes observation rows matching the filter (AND-combined).
// Refuses an empty filter so the whole log can't be wiped by accident.
func (s *Store) DeleteObservations(ctx context.Context, f store.ObsDeleteFilter) (int64, error) {
	if f.Empty() {
		return 0, fmt.Errorf("sqlite: refusing empty observation-delete filter")
	}
	var where []string
	var args []any
	if f.Subject != "" {
		where = append(where, "subject=?")
		args = append(args, f.Subject)
	}
	if f.Attribute != "" {
		where = append(where, "attribute=?")
		args = append(args, f.Attribute)
	}
	if f.Value != "" {
		where = append(where, "value=?")
		args = append(args, f.Value)
	}
	if f.ValuePrefix != "" {
		where = append(where, `value LIKE ? ESCAPE '\'`)
		args = append(args, escapeLike(f.ValuePrefix)+"%")
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM observations WHERE `+strings.Join(where, " AND "), args...)
	if err != nil {
		return 0, fmt.Errorf("sqlite: delete observations: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// escapeLike escapes LIKE wildcards so a literal prefix matches literally.
func escapeLike(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "%", "\\%")
	s = strings.ReplaceAll(s, "_", "\\_")
	return s
}

// LatestAvailability returns the most recent online state per host (stable_id).
func (s *Store) LatestAvailability(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.stable_id, a.online FROM availability_events a
		JOIN (SELECT stable_id, MAX(id) AS mid FROM availability_events GROUP BY stable_id) m
		ON a.id = m.mid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		var online int
		if err := rows.Scan(&id, &online); err != nil {
			return nil, err
		}
		out[id] = online != 0
	}
	return out, rows.Err()
}

// AppendAvailability records online/offline transition events.
func (s *Store) AppendAvailability(ctx context.Context, events []entity.AvailabilityEvent) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO availability_events (stable_id, online, at) VALUES (?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range events {
		online := 0
		if e.Online {
			online = 1
		}
		if _, err := stmt.ExecContext(ctx, e.StableID, online, ft(e.At)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AvailabilityForHost returns a host's transition events, oldest first.
func (s *Store) AvailabilityForHost(ctx context.Context, stableID string) ([]entity.AvailabilityEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT online, at FROM availability_events
		WHERE stable_id=? ORDER BY at ASC, id ASC`, stableID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.AvailabilityEvent
	for rows.Next() {
		var online int
		var at string
		if err := rows.Scan(&online, &at); err != nil {
			return nil, err
		}
		t, _ := parseTime(at)
		out = append(out, entity.AvailabilityEvent{StableID: stableID, Online: online != 0, At: t})
	}
	return out, rows.Err()
}

// Backup writes a consistent snapshot of the database to destPath using
// SQLite's VACUUM INTO (safe to run on a live DB; a file at destPath is replaced).
// Sign-in sessions are left out: the copy is emptied of them and vacuumed
// again, so not even their freed pages remain in the file.
func (s *Store) Backup(ctx context.Context, destPath string) error {
	if err := os.Remove(destPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	// Create the copy owner-only before SQLite writes it (VACUUM INTO takes
	// an empty file), so it is never readable by other users, even briefly.
	f, err := os.OpenFile(destPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, newFileMode)
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
		_ = os.Remove(destPath)
		return err
	}
	if err := dropSessions(ctx, destPath); err != nil {
		_ = os.Remove(destPath)
		return fmt.Errorf("sqlite: strip sessions from backup: %w", err)
	}
	return nil
}

// dropSessions deletes every sign-in session from the database file at path
// and vacuums it, so the rows leave no trace in free pages. Used on a backup
// copy, which must never carry a sign-in.
func dropSessions(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var n int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name='sessions'`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, `VACUUM`)
	return err
}

// ClearSessions ends every sign-in session in this database and vacuums the
// file. A restore calls it on the staged copy before swapping it in, so a
// restore never signs anyone in, including the admin who ran it.
func (s *Store) ClearSessions(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `VACUUM`)
	return err
}

// AllAvailability returns every host's transition events, oldest first.
func (s *Store) AllAvailability(ctx context.Context) ([]entity.AvailabilityEvent, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT stable_id, online, at FROM availability_events ORDER BY at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []entity.AvailabilityEvent
	for rows.Next() {
		var e entity.AvailabilityEvent
		var online int
		var at string
		if err := rows.Scan(&e.StableID, &online, &at); err != nil {
			return nil, err
		}
		e.Online = online != 0
		e.At, _ = parseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// LastSeenBySubject returns the newest non-manual observation time per subject —
// i.e. how recently each device was actually seen on the network (manual
// annotations are excluded so a hand-edited name doesn't keep a gone device alive).
func (s *Store) LastSeenBySubject(ctx context.Context) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT subject, MAX(observed_at) FROM observations
		WHERE source != ? GROUP BY subject`, string(observation.SourceManual))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var subject, at string
		if err := rows.Scan(&subject, &at); err != nil {
			return nil, err
		}
		if t, err := parseTime(at); err == nil {
			out[subject] = t
		}
	}
	return out, rows.Err()
}

// ── helpers ──────────────────────────────────────────────────────────────────

func ft(t time.Time) string { return t.UTC().Format(rfc3339ms) }

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	// Tolerate both the ms-precision write format and plain RFC3339.
	for _, layout := range []string{rfc3339ms, time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("sqlite: cannot parse time %q", s)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullIntPtr(n sql.NullInt64) *int {
	if !n.Valid {
		return nil
	}
	v := int(n.Int64)
	return &v
}

func nullInt64Ptr(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	v := n.Int64
	return &v
}

// Checkpoint folds the write-ahead log of the database file at path into
// the file and truncates it, so the file holds every committed change on
// its own and can be moved without its -wal. Nothing may have the file
// open. It returns an error when SQLite could not complete the checkpoint,
// such as for a damaged file; the caller then keeps the -wal with it.
func Checkpoint(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", fileURI(path, "_pragma=busy_timeout(5000)&_pragma=trusted_schema(0)"))
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var busy, logFrames, done int
	if err := db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &done); err != nil {
		return fmt.Errorf("sqlite: checkpoint %q: %w", path, err)
	}
	if busy != 0 {
		return fmt.Errorf("sqlite: checkpoint %q: the database is in use", path)
	}
	return db.Close()
}

// HasHeader reports whether the file at path starts with the SQLite magic.
func HasHeader(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 16)
	if _, err := io.ReadFull(f, b); err != nil {
		return false
	}
	return string(b) == "SQLite format 3\x00"
}
