package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
)

// compatVersion is the migration that creates the tessera_compat table.
const compatVersion = "0035_compat"

// minReader declares, for every migration, the version an older Tessera
// must be at least to run the database after it: the version that
// introduced the migration when it breaks the releases before, or "" when
// they still run (an added table or a column with a default, which older
// code never names, or a data-only step). A migration missing from here
// fails TestEveryMigrationDeclaresCompat.
//
// How the values were found: 0001-0019 came with 1.0, 0020 with 1.1.0,
// 0021-0032 with 2.0.0, 0033 with 2.1.0, and 0034-0035 with 2.1.3 (the
// migrations each release tag carries). Older code was then checked for
// statements the new schema breaks. Only 0032 does: it replaced
// sessions.token with token_hash, and 1.1.2 inserts into sessions.token,
// so no one can sign in to 1.1.2 on a 2.0 database. 0020 adds columns with
// defaults that 1.0.x never names. 0033 adds columns and a table 2.0.1
// ignores; 2.0.1 runs a 2.1 database with two-step sign-in off, as the
// 2.1.0 release notes say. 0034 changes no schema, and 2.1.2 runs a 2.1.3
// database.
var minReader = map[string]string{
	"0001_init": "", "0002_settings_users": "", "0003_host_icon": "", "0004_host_firmware": "",
	"0005_conflict_resolutions": "", "0006_host_ignored": "", "0007_host_model": "", "0008_topology_speed": "",
	"0009_host_tags": "", "0010_security_suppressions": "", "0011_security_suppression_expiry": "",
	"0012_availability_events": "", "0013_address_dhcp": "", "0014_host_merges": "", "0015_conflict_provenance": "",
	"0016_source_precedence": "", "0017_api_tokens": "", "0018_events": "", "0019_host_os_version": "",
	"0020_host_identification_provenance": "",
	"0021_exclusions":                     "", "0022_user_preferences": "", "0023_coverage": "", "0024_host_device_ids": "",
	"0025_conflict_confidence": "", "0026_changes": "", "0027_displaced_verdicts": "", "0028_address_foreign": "",
	"0029_api_token_expiry": "", "0030_session_user_id": "", "0031_session_owner_check": "",
	"0032_session_token_hash": "2.0.0",
	"0033_two_step":           "",
	"0034_orphan_repair":      "",
	"0035_compat":             "",
}

// floorVersion is the marker when no applied migration raises it: any
// version that records migrations can run the database.
const floorVersion = "1.0.0"

// ParsedVersion is a version in the strict form MAJOR.MINOR.PATCH, with an
// optional pre-release suffix after a hyphen (2.2.0-rc1), as Semantic
// Versioning 2.0 defines it. Build metadata (+...) is not accepted.
type ParsedVersion struct {
	Major, Minor, Patch int
	Pre                 []string // dot-separated pre-release identifiers, nil for a release
}

// ParseVersion parses s strictly: three decimal numbers without leading
// zeros, then an optional pre-release suffix of [0-9A-Za-z-] identifiers.
// Anything else ("docker", a git hash, "v2.1.3", "2.1", "") is an error, so
// a version that does not parse can never pass a check by reading as 0.
func ParseVersion(s string) (ParsedVersion, error) {
	var v ParsedVersion
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return v, fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", s)
	}
	nums := make([]int, 3)
	for i, p := range parts {
		n, ok := parseNumericID(p)
		if !ok {
			return v, fmt.Errorf("version %q is not MAJOR.MINOR.PATCH", s)
		}
		nums[i] = n
	}
	v.Major, v.Minor, v.Patch = nums[0], nums[1], nums[2]
	if hasPre {
		for _, id := range strings.Split(pre, ".") {
			if id == "" || strings.Trim(id, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-") != "" {
				return ParsedVersion{}, fmt.Errorf("version %q has a malformed pre-release suffix", s)
			}
			if _, isNum := allDigits(id); isNum && len(id) > 1 && id[0] == '0' {
				return ParsedVersion{}, fmt.Errorf("version %q has a malformed pre-release suffix", s)
			}
			v.Pre = append(v.Pre, id)
		}
	}
	return v, nil
}

func allDigits(s string) (int, bool) {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

// parseNumericID is a version number: digits, no leading zero but 0 itself.
func parseNumericID(s string) (int, bool) {
	n, ok := allDigits(s)
	if !ok || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	return n, true
}

// Compare orders versions as Semantic Versioning 2.0 does: by MAJOR, MINOR
// and PATCH, then a pre-release sorts before its release (2.2.0-rc1 <
// 2.2.0), and pre-releases compare identifier by identifier (numbers
// numerically and below words, words in ASCII order, a shorter list first
// when the rest is equal). So a marker of 2.2.0-rc1 admits 2.2.0, and a
// marker of 2.2.0 refuses 2.2.0-rc1.
func (a ParsedVersion) Compare(b ParsedVersion) int {
	for _, d := range [][2]int{{a.Major, b.Major}, {a.Minor, b.Minor}, {a.Patch, b.Patch}} {
		if d[0] != d[1] {
			return cmpInt(d[0], d[1])
		}
	}
	switch {
	case len(a.Pre) == 0 && len(b.Pre) == 0:
		return 0
	case len(a.Pre) == 0:
		return 1
	case len(b.Pre) == 0:
		return -1
	}
	for i := 0; i < min(len(a.Pre), len(b.Pre)); i++ {
		x, y := a.Pre[i], b.Pre[i]
		nx, xNum := allDigits(x)
		ny, yNum := allDigits(y)
		switch {
		case xNum && yNum:
			if nx != ny {
				return cmpInt(nx, ny)
			}
		case xNum:
			return -1
		case yNum:
			return 1
		case x != y:
			return strings.Compare(x, y)
		}
	}
	return cmpInt(len(a.Pre), len(b.Pre))
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// CompareVersions compares two versions that must both parse strictly.
func CompareVersions(a, b string) (int, error) {
	pa, err := ParseVersion(a)
	if err != nil {
		return 0, err
	}
	pb, err := ParseVersion(b)
	if err != nil {
		return 0, err
	}
	return pa.Compare(pb), nil
}

// mustCompare is CompareVersions for versions this source declares
// (minReader, floorVersion), which TestMinReaderValuesParse checks.
func mustCompare(a, b string) int {
	c, err := CompareVersions(a, b)
	if err != nil {
		panic(err)
	}
	return c
}

// requiredReader is the highest minReader of the applied migrations.
func requiredReader(applied []string) string {
	v := floorVersion
	for _, m := range applied {
		if r := minReader[m]; r != "" && mustCompare(r, v) > 0 {
			v = r
		}
	}
	return v
}

// raiseCompat sets the marker to at least what the migrations applied so
// far (and the one in this transaction) require. It runs in the
// migration's transaction, so a schema change and the marker that guards
// it commit together.
func raiseCompat(ctx context.Context, tx *sql.Tx, current string) error {
	rows, err := tx.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return err
	}
	applied := []string{current}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		applied = append(applied, v)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	want := requiredReader(applied)
	var have string
	switch err := tx.QueryRowContext(ctx, `SELECT min_version FROM tessera_compat WHERE id = 1`).Scan(&have); {
	case errors.Is(err, sql.ErrNoRows):
		_, err := tx.ExecContext(ctx, `INSERT INTO tessera_compat (id, min_version) VALUES (1, ?)`, want)
		return err
	case err != nil:
		return err
	}
	c, err := CompareVersions(want, have)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadMarker, err)
	}
	if c > 0 {
		_, err := tx.ExecContext(ctx, `UPDATE tessera_compat SET min_version = ? WHERE id = 1`, want)
		return err
	}
	return nil
}

// compatSteps are the migration steps that keep the marker: 0035 sets it,
// and every later migration that breaks older versions raises it.
func compatSteps() map[string]func(ctx context.Context, tx *sql.Tx) error {
	steps := map[string]func(ctx context.Context, tx *sql.Tx) error{}
	for m, r := range minReader {
		if m == compatVersion || (m > compatVersion && r != "") {
			steps[m] = func(ctx context.Context, tx *sql.Tx) error { return raiseCompat(ctx, tx, m) }
		}
	}
	return steps
}

// Compat is what a database says about the versions that can run it.
type Compat struct {
	MinVersion string   // the marker, or the value its known migrations imply when it has none
	Recorded   bool     // the marker is stored (2.1.3 and later wrote it)
	Unknown    []string // migrations this build does not know: a newer version has used the database
	Pending    []string // migrations this build has that the database does not record yet
	Applied    int
	// LastApplied is the newest migration this build knows that the
	// database records, such as 0034_orphan_repair.
	LastApplied string
}

// ErrNeedsNewer means a database's marker names a version newer than the
// one running: a newer Tessera changed it in a way this one cannot read.
var ErrNeedsNewer = errors.New("needs a newer version of Tessera")

// ReadCompat reads the marker and migration history of the database file
// at path without writing anything, before anything opens it for writes.
// ok is false when there is no database to read: no file, an empty one,
// or one with no migration history yet.
func ReadCompat(ctx context.Context, path string) (c Compat, ok bool, err error) {
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		return Compat{}, false, nil
	}
	st, err := OpenReadOnly(path)
	if err != nil {
		return Compat{}, false, err
	}
	defer st.Close()
	return st.readCompat(ctx)
}

func (s *Store) readCompat(ctx context.Context) (Compat, bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM sqlite_master WHERE type='table' AND name='schema_migrations'`).Scan(&n); err != nil {
		return Compat{}, false, err
	}
	if n == 0 {
		return Compat{}, false, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return Compat{}, false, err
	}
	var c Compat
	have := map[string]bool{}
	var known []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return Compat{}, false, err
		}
		have[v] = true
		c.Applied++
		if _, ok := minReader[v]; ok {
			known = append(known, v)
			if v > c.LastApplied {
				c.LastApplied = v
			}
		} else {
			c.Unknown = append(c.Unknown, v)
		}
	}
	if err := rows.Close(); err != nil {
		return Compat{}, false, err
	}
	if c.Applied == 0 {
		return Compat{}, false, nil
	}
	names, err := fs.Glob(migrationsFS, "migrations/*.up.sql")
	if err != nil {
		return Compat{}, false, err
	}
	for _, name := range names {
		v := strings.TrimSuffix(strings.TrimPrefix(name, "migrations/"), ".up.sql")
		if !have[v] {
			c.Pending = append(c.Pending, v)
		}
	}
	sort.Strings(c.Unknown)
	sort.Strings(c.Pending)
	c.MinVersion = requiredReader(known)
	marker, recorded, err := s.readMarker(ctx)
	if err != nil {
		return Compat{}, false, err
	}
	if recorded {
		c.MinVersion, c.Recorded = marker, true
	}
	return c, true, nil
}

// ErrBadMarker means the tessera_compat table holds something other than
// one row with a strict MAJOR.MINOR.PATCH version: it was edited by hand
// or damaged, and no version can tell whether it may run the database.
var ErrBadMarker = errors.New("the database's oldest-version record is not valid")

// readMarker reads tessera_compat. A missing table or row is not an error
// (recorded is false: the value is derived from the migrations); more than
// one row, or a value that does not parse strictly, is ErrBadMarker.
func (s *Store) readMarker(ctx context.Context) (string, bool, error) {
	// Whatever object holds the name: only the table migration 0035
	// creates is the marker. A view, trigger or index of that name, or a
	// table of another shape, would hide or fake it.
	var types []string
	trows, err := s.db.QueryContext(ctx, `SELECT type FROM sqlite_master WHERE name = 'tessera_compat' COLLATE NOCASE`)
	if err != nil {
		return "", false, err
	}
	for trows.Next() {
		var t string
		if err := trows.Scan(&t); err != nil {
			trows.Close()
			return "", false, err
		}
		types = append(types, t)
	}
	trows.Close()
	if err := trows.Err(); err != nil {
		return "", false, err
	}
	switch {
	case len(types) == 0:
		return "", false, nil
	case len(types) > 1 || types[0] != "table":
		return "", false, fmt.Errorf("%w: tessera_compat is %s, not the table Tessera creates", ErrBadMarker, objectList(types))
	}
	var cols []string
	crows, err := s.db.QueryContext(ctx, `SELECT name FROM pragma_table_info('tessera_compat') ORDER BY cid`)
	if err != nil {
		return "", false, err
	}
	for crows.Next() {
		var c string
		if err := crows.Scan(&c); err != nil {
			crows.Close()
			return "", false, err
		}
		cols = append(cols, c)
	}
	crows.Close()
	if strings.Join(cols, ",") != "id,min_version" {
		return "", false, fmt.Errorf("%w: tessera_compat has the columns (%s), not (id, min_version)", ErrBadMarker, strings.Join(cols, ", "))
	}
	rows, err := s.db.QueryContext(ctx, `SELECT CAST(min_version AS BLOB) FROM tessera_compat`)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	var vals []string
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return "", false, err
		}
		vals = append(vals, string(b))
	}
	if err := rows.Err(); err != nil {
		return "", false, err
	}
	switch len(vals) {
	case 0:
		return "", false, nil
	case 1:
	default:
		return "", false, fmt.Errorf("%w: it has %d rows, and it must have one", ErrBadMarker, len(vals))
	}
	if _, err := ParseVersion(vals[0]); err != nil {
		return "", false, fmt.Errorf("%w: %v", ErrBadMarker, err)
	}
	return vals[0], true, nil
}

func isNoSuchTable(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table")
}

// NeedsNewerError is a database whose marker names a version newer than
// the one running. It is ErrNeedsNewer and, for the restore checks, also
// ErrNewerSchema.
type NeedsNewerError struct{ Needs, Have string }

func (e *NeedsNewerError) Error() string {
	return fmt.Sprintf("it needs Tessera %s or later, and this is %s", e.Needs, e.Have)
}

func (e *NeedsNewerError) Is(target error) bool {
	return target == ErrNeedsNewer || target == ErrNewerSchema
}

// CheckCompat refuses a database whose marker is newer than version.
func (c Compat) CheckCompat(version string) error {
	cmp, err := CompareVersions(c.MinVersion, version)
	if err != nil {
		return err
	}
	if cmp > 0 {
		return &NeedsNewerError{Needs: c.MinVersion, Have: version}
	}
	return nil
}

// objectList names SQLite object types with the right article: "a view",
// "an index", "a table and a trigger".
func objectList(types []string) string {
	parts := make([]string, len(types))
	for i, t := range types {
		if t != "" && strings.ContainsRune("aeiou", rune(t[0])) {
			parts[i] = "an " + t
		} else {
			parts[i] = "a " + t
		}
	}
	return strings.Join(parts, " and ")
}
