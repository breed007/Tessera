package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// orphanRepairVersion is the migration whose Go step repairs foreign-key
// violations left from before 2.1.3.
const orphanRepairVersion = "0034_orphan_repair"

// OrphanRepair is what the 0034 migration did: rows deleted and rows whose
// reference was cleared, per table, and violations it left because their
// constraint has no action that repairs them. Ran is false when 0034 had
// already been applied before this Migrate.
type OrphanRepair struct {
	Ran     bool
	Deleted map[string]int // by table, cascaded deletions included
	Cleared map[string]int // rows given NULL or the default by SET NULL or SET DEFAULT, by table
	Left    map[string]int // NO ACTION, RESTRICT, or an action that failed
}

// Total is the number of rows deleted or changed.
func (r OrphanRepair) Total() int {
	n := 0
	for _, c := range r.Deleted {
		n += c
	}
	for _, c := range r.Cleared {
		n += c
	}
	return n
}

// LeftTotal is the number of violations left in place.
func (r OrphanRepair) LeftTotal() int {
	n := 0
	for _, c := range r.Left {
		n += c
	}
	return n
}

// Summary is "addresses deleted 3, recovery_codes deleted 2" (tables in
// order), with "left" entries after; "" when there is nothing to say.
func (r OrphanRepair) Summary() string {
	var parts []string
	add := func(m map[string]int, what string) {
		tables := make([]string, 0, len(m))
		for t, n := range m {
			if n > 0 {
				tables = append(tables, t)
			}
		}
		sort.Strings(tables)
		for _, t := range tables {
			parts = append(parts, fmt.Sprintf("%s %s %d", t, what, m[t]))
		}
	}
	add(r.Deleted, "deleted")
	add(r.Cleared, "cleared")
	add(r.Left, "left")
	return strings.Join(parts, ", ")
}

// fkAction is one foreign key of a child table.
type fkAction struct {
	cols     []string
	onDelete string
}

// repairOrphans applies, to every row PRAGMA foreign_key_check reports, the
// ON DELETE action of the constraint it violates: what SQLite would have
// done had foreign keys been on when the parent row was deleted. CASCADE
// deletes the row (and, foreign keys being on, its own children); SET NULL
// and SET DEFAULT change the reference. It repeats until a pass changes
// nothing, since a repair can orphan another row.
//
// NO ACTION and RESTRICT violations are left and counted: with foreign
// keys on, SQLite would have refused the parent's deletion, so there is no
// action to replay, and deleting the row could lose data the operator
// meant to keep. Tessera's schema has none; a constraint added later would
// need its own decision. The same goes for a row foreign_key_check cannot
// name (no rowid) and for an action that fails (SET NULL on a NOT NULL
// column, a default that is itself missing).
//
// Rows that violate nothing are never touched. It reads and writes only
// through tx, and logs nothing: the caller reports the counts.
func repairOrphans(ctx context.Context, tx *sql.Tx) (OrphanRepair, error) {
	r := OrphanRepair{Ran: true, Deleted: map[string]int{}, Cleared: map[string]int{}, Left: map[string]int{}}

	children, err := fkChildTables(ctx, tx)
	if err != nil {
		return r, err
	}
	before := map[string]int{}
	for _, t := range children {
		n, err := countRows(ctx, tx, t)
		if err != nil {
			return r, err
		}
		before[t] = n
	}

	fks := map[string]map[int]fkAction{}
	cleared := map[string]map[int64]bool{} // rows changed, so a row with two cleared references counts once
	stuck := map[string]bool{}             // "table/rowid/fkid" already found unrepairable
	const maxPasses = 50                   // a cascade chain deeper than this is not in the schema
	for pass := 0; pass < maxPasses; pass++ {
		vs, err := foreignKeyCheck(ctx, tx)
		if err != nil {
			return r, err
		}
		progress := false
		for _, v := range vs {
			id := fmt.Sprintf("%s/%d/%d/%t", v.table, v.rowid.Int64, v.fkid, v.rowid.Valid)
			if stuck[id] {
				continue
			}
			if !v.rowid.Valid {
				stuck[id] = true
				continue
			}
			if fks[v.table] == nil {
				if fks[v.table], err = foreignKeys(ctx, tx, v.table); err != nil {
					return r, err
				}
			}
			fk, ok := fks[v.table][v.fkid]
			if !ok {
				stuck[id] = true
				continue
			}
			done, err := applyAction(ctx, tx, v.table, v.rowid.Int64, fk)
			if err != nil {
				return r, err
			}
			switch {
			case !done:
				stuck[id] = true
			case fk.onDelete == "CASCADE":
				progress = true // counted below, with what it cascaded to
			default:
				if cleared[v.table] == nil {
					cleared[v.table] = map[int64]bool{}
				}
				cleared[v.table][v.rowid.Int64] = true
				progress = true
			}
		}
		if !progress {
			break
		}
	}

	for _, t := range children {
		n, err := countRows(ctx, tx, t)
		if err != nil {
			return r, err
		}
		if d := before[t] - n; d > 0 {
			r.Deleted[t] = d
		}
	}
	for t, rows := range cleared {
		for id := range rows {
			// A row cleared and later deleted counts as deleted only.
			var one int
			err := tx.QueryRowContext(ctx, `SELECT 1 FROM `+quoteIdent(t)+` WHERE rowid = ?`, id).Scan(&one)
			if err == nil {
				r.Cleared[t]++
			} else if !errors.Is(err, sql.ErrNoRows) {
				return r, err
			}
		}
	}
	vs, err := foreignKeyCheck(ctx, tx)
	if err != nil {
		return r, err
	}
	for _, v := range vs {
		r.Left[v.table]++
	}
	return r, nil
}

// applyAction replays fk's ON DELETE action on one row. done is false when
// the action does not repair a violation (NO ACTION, RESTRICT) or SQLite
// refused it; the transaction goes on either way, since SQLite undoes only
// the failed statement.
func applyAction(ctx context.Context, tx *sql.Tx, table string, rowid int64, fk fkAction) (done bool, err error) {
	var stmt string
	switch fk.onDelete {
	case "CASCADE":
		stmt = fmt.Sprintf(`DELETE FROM %s WHERE rowid = ?`, quoteIdent(table))
	case "SET NULL", "SET DEFAULT":
		defaults := map[string]string{}
		if fk.onDelete == "SET DEFAULT" {
			if defaults, err = columnDefaults(ctx, tx, table); err != nil {
				return false, err
			}
		}
		set := make([]string, 0, len(fk.cols))
		for _, c := range fk.cols {
			val := "NULL"
			if d, ok := defaults[c]; ok && d != "" {
				val = "(" + d + ")" // the schema's own default expression
			}
			set = append(set, quoteIdent(c)+" = "+val)
		}
		stmt = fmt.Sprintf(`UPDATE %s SET %s WHERE rowid = ?`, quoteIdent(table), strings.Join(set, ", "))
	default:
		return false, nil
	}
	// Each action runs inside a savepoint. A constraint error undoes only
	// that action and the row is left. Any other error (a full disk, a
	// read-only file) aborts the repair, and with it the migration: SQLite
	// may already have rolled the whole transaction back on its own, and
	// carrying on would commit each later statement by itself. If the
	// transaction is gone, ROLLBACK TO fails too ("no such savepoint"),
	// which also aborts.
	if _, err := tx.ExecContext(ctx, `SAVEPOINT orphan_repair`); err != nil {
		return false, err
	}
	if _, err := repairExec(ctx, tx, stmt, rowid); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if !isConstraint(err) {
			return false, fmt.Errorf("repair %s: %w", table, err)
		}
		if _, rerr := tx.ExecContext(ctx, `ROLLBACK TO orphan_repair`); rerr != nil {
			return false, fmt.Errorf("repair %s: %v; then: %w", table, err, rerr)
		}
		if _, rerr := tx.ExecContext(ctx, `RELEASE orphan_repair`); rerr != nil {
			return false, rerr
		}
		return false, nil // a constraint refused it: leave the row
	}
	if _, err := tx.ExecContext(ctx, `RELEASE orphan_repair`); err != nil {
		return false, err
	}
	return true, nil
}

// repairExec runs one repair statement; tests replace it to inject errors.
var repairExec = func(ctx context.Context, tx *sql.Tx, stmt string, args ...any) (sql.Result, error) {
	return tx.ExecContext(ctx, stmt, args...)
}

type fkViolation struct {
	table string
	rowid sql.NullInt64
	fkid  int
}

func foreignKeyCheck(ctx context.Context, tx *sql.Tx) ([]fkViolation, error) {
	rows, err := tx.QueryContext(ctx, `PRAGMA foreign_key_check`)
	if err != nil {
		return nil, fmt.Errorf("foreign_key_check: %w", err)
	}
	defer rows.Close()
	var out []fkViolation
	for rows.Next() {
		var v fkViolation
		var parent string
		if err := rows.Scan(&v.table, &v.rowid, &parent, &v.fkid); err != nil {
			return nil, fmt.Errorf("foreign_key_check: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// fkChildTables is every table with at least one foreign key.
func fkChildTables(ctx context.Context, tx *sql.Tx) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT m.name FROM sqlite_master m, pragma_foreign_key_list(m.name) f
		WHERE m.type = 'table' ORDER BY m.name`)
	if err != nil {
		return nil, fmt.Errorf("list foreign keys: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func foreignKeys(ctx context.Context, tx *sql.Tx, table string) (map[int]fkAction, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, "from", on_delete FROM pragma_foreign_key_list(?) ORDER BY id, seq`, table)
	if err != nil {
		return nil, fmt.Errorf("foreign keys of %s: %w", table, err)
	}
	defer rows.Close()
	out := map[int]fkAction{}
	for rows.Next() {
		var id int
		var col, onDelete string
		if err := rows.Scan(&id, &col, &onDelete); err != nil {
			return nil, err
		}
		fk := out[id]
		fk.cols = append(fk.cols, col)
		fk.onDelete = strings.ToUpper(onDelete)
		out[id] = fk
	}
	return out, rows.Err()
}

func columnDefaults(ctx context.Context, tx *sql.Tx, table string) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name, dflt_value FROM pragma_table_info(?)`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var name string
		var d sql.NullString
		if err := rows.Scan(&name, &d); err != nil {
			return nil, err
		}
		out[name] = d.String
	}
	return out, rows.Err()
}

func countRows(ctx context.Context, tx *sql.Tx, table string) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+quoteIdent(table)).Scan(&n)
	return n, err
}

// quoteIdent quotes a table or column name from the schema for SQL.
func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
