package sqlite

import (
	"context"
	"errors"
	"github.com/breed007/Tessera/internal/release"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Every migration says whether it breaks older versions, so a new one
// cannot be added without deciding.
func TestEveryMigrationDeclaresCompat(t *testing.T) {
	names, err := fs.Glob(migrationsFS, "migrations/*.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, n := range names {
		v := strings.TrimSuffix(strings.TrimPrefix(n, "migrations/"), ".up.sql")
		files[v] = true
		if _, ok := minReader[v]; !ok {
			t.Errorf("migration %s has no minReader entry", v)
		}
	}
	for v := range minReader {
		if !files[v] {
			t.Errorf("minReader names %s, which has no migration file", v)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"2.1.3", "2.1.3", 0}, {"2.0.0", "2.1.3", -1}, {"2.10.0", "2.9.9", 1}, {"3.0.0", "2.99.99", 1},
		// A pre-release sorts before its release, after the one before.
		{"2.1.4-rc1", "2.1.4", -1}, {"2.1.4-rc1", "2.1.3", 1}, {"2.2.0", "2.2.0-rc.2", 1},
		{"2.2.0-alpha", "2.2.0-beta", -1}, {"2.2.0-rc.2", "2.2.0-rc.10", -1}, {"2.2.0-1", "2.2.0-rc", -1},
		{"2.2.0-rc", "2.2.0-rc.1", -1},
	} {
		got, err := CompareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("CompareVersions(%s, %s) = %d, %v; want %d", c.a, c.b, got, err, c.want)
		}
	}
	// Nothing that is not MAJOR.MINOR.PATCH parses, so nothing reads as 0.
	for _, bad := range []string{"", "docker", "abc", "v9.0.0", "2.1", "2.1.3.4", "2.01.3", "2.1.x", "2.1.3-", "2.1.3-rc..1", "2.1.3-01",
		"2.1.3+build", "\x00", "c42ff7f", " 2.1.3", "-1.0.0"} {
		if _, err := ParseVersion(bad); err == nil {
			t.Errorf("ParseVersion(%q) accepted", bad)
		}
		if _, err := CompareVersions(bad, "2.1.3"); err == nil {
			t.Errorf("CompareVersions(%q, 2.1.3) compared", bad)
		}
	}
}

// Every declared value parses, and this release meets all of them, or it
// would refuse its own databases.
func TestMinReaderValuesParse(t *testing.T) {
	for m, v := range minReader {
		if v == "" {
			continue
		}
		if _, err := ParseVersion(v); err != nil {
			t.Errorf("%s: %v", m, err)
		}
	}
	if _, err := ParseVersion(floorVersion); err != nil {
		t.Error(err)
	}
	if _, err := ParseVersion(release.Version); err != nil {
		t.Fatalf("release.Version: %v", err)
	}
	for m, v := range minReader {
		if v != "" && mustCompare(v, release.Version) > 0 {
			t.Errorf("%s needs %s, above this release %s: it would refuse its own databases", m, v, release.Version)
		}
	}
}

// A marker that is present but not one strict version, or more than one
// row, is refused; a missing table or row keeps the derived value.
func TestBadMarker(t *testing.T) {
	ctx := context.Background()
	for name, stmts := range map[string][]string{
		"word":       {`UPDATE tessera_compat SET min_version = 'abc'`},
		"empty":      {`UPDATE tessera_compat SET min_version = ''`},
		"v prefix":   {`UPDATE tessera_compat SET min_version = 'v9.0.0'`},
		"nul":        {`UPDATE tessera_compat SET min_version = x'00'`},
		"integer":    {`UPDATE tessera_compat SET min_version = 9`},
		"two parts":  {`UPDATE tessera_compat SET min_version = '2.1'`},
		"build meta": {`UPDATE tessera_compat SET min_version = '2.1.3+x'`},
		"view":       {`DROP TABLE tessera_compat`, `CREATE VIEW tessera_compat AS SELECT 1 AS id, '1.0.0' AS min_version`},
		"index":      {`DROP TABLE tessera_compat`, `CREATE TABLE synthetic (x)`, `CREATE INDEX tessera_compat ON synthetic (x)`},
		"other shape": {
			`DROP TABLE tessera_compat`, `CREATE TABLE tessera_compat (id INTEGER, min_version TEXT, extra TEXT)`,
			`INSERT INTO tessera_compat VALUES (1, '2.0.0', '')`,
		},
		"two rows": {
			`CREATE TABLE t2 AS SELECT * FROM tessera_compat`, `DROP TABLE tessera_compat`,
			`CREATE TABLE tessera_compat (id INTEGER, min_version TEXT NOT NULL)`,
			`INSERT INTO tessera_compat VALUES (1, '2.0.0'), (2, '9.0.0')`, `DROP TABLE t2`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			path, st := migratedDB(t)
			mustExec(t, st.db, stmts...)
			st.Close()
			if _, _, err := ReadCompat(ctx, path); !errors.Is(err, ErrBadMarker) {
				t.Errorf("ReadCompat → %v, want ErrBadMarker", err)
			}
			if err := CheckRestoreFor(ctx, path, "2.1.3"); !errors.Is(err, ErrForeignSchema) {
				t.Errorf("restore → %v, want refused", err)
			}
		})
	}
	for name, stmt := range map[string]string{"no row": `DELETE FROM tessera_compat`, "no table": `DROP TABLE tessera_compat`} {
		t.Run(name, func(t *testing.T) {
			path, st := migratedDB(t)
			mustExec(t, st.db, stmt)
			st.Close()
			c, ok, err := ReadCompat(ctx, path)
			if err != nil || !ok || c.Recorded || c.MinVersion != "2.0.0" {
				t.Errorf("%+v %v %v, want the derived 2.0.0", c, ok, err)
			}
		})
	}
	// A pre-release marker compares by precedence: 2.1.4-rc1 is above 2.1.3.
	path, st := migratedDB(t)
	mustExec(t, st.db, `UPDATE tessera_compat SET min_version = '2.1.4-rc1'`)
	st.Close()
	c, _, err := ReadCompat(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	var needs *NeedsNewerError
	if err := c.CheckCompat("2.1.3"); !errors.As(err, &needs) || needs.Needs != "2.1.4-rc1" {
		t.Errorf("2.1.4-rc1 against 2.1.3 → %v", err)
	}
	if err := c.CheckCompat("2.1.4"); err != nil {
		t.Errorf("2.1.4-rc1 against 2.1.4 → %v", err)
	}
	// The version checked against must parse too.
	if err := c.CheckCompat("docker"); err == nil {
		t.Error("CheckCompat(docker) passed")
	}
}

func migratedDB(t *testing.T) (string, *Store) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tessera.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return path, st
}

// A new install and an upgraded one both record 2.0.0: 0032 is the only
// migration so far that older versions cannot run.
func TestCompatMarkerValues(t *testing.T) {
	path, st := migratedDB(t)
	c, ok, err := st.readCompat(context.Background())
	if err != nil || !ok || !c.Recorded || c.MinVersion != "2.0.0" || len(c.Pending) != 0 || len(c.Unknown) != 0 || c.LastApplied != compatVersion {
		t.Fatalf("new install: %+v ok=%v err=%v", c, ok, err)
	}
	// As 2.1.2 left it: no 0034, no 0035, no marker table. The value is
	// derived, and it is the one 0035 then records.
	mustExec(t, st.db, `DELETE FROM schema_migrations WHERE version IN ('0034_orphan_repair', '0035_compat')`, `DROP TABLE tessera_compat`)
	st.Close()
	c, ok, err = ReadCompat(context.Background(), path)
	if err != nil || !ok || c.Recorded || c.MinVersion != "2.0.0" || strings.Join(c.Pending, ",") != "0034_orphan_repair,0035_compat" {
		t.Fatalf("2.1.2 database: %+v ok=%v err=%v", c, ok, err)
	}
	st2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if err := st2.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c, _, _ := st2.readCompat(context.Background()); !c.Recorded || c.MinVersion != "2.0.0" {
		t.Errorf("after the upgrade: %+v", c)
	}
	// A database from before 2.0 (1.1.2 had 0001-0020) needs only 1.0.0.
	if v := requiredReader([]string{"0001_init", "0020_host_identification_provenance"}); v != floorVersion {
		t.Errorf("1.1.2 database requires %s", v)
	}
}

// A breaking migration raises the marker to its version; a non-breaking one
// leaves it; the marker never goes down.
func TestRaiseCompat(t *testing.T) {
	_, st := migratedDB(t)
	ctx := context.Background()
	minReader["0098_future_additive"] = ""
	minReader["0099_future_breaking"] = "9.1.0"
	t.Cleanup(func() {
		delete(minReader, "0098_future_additive")
		delete(minReader, "0099_future_breaking")
	})
	marker := func() string {
		var v string
		if err := st.db.QueryRow(`SELECT min_version FROM tessera_compat`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	inTx := func(version string) {
		tx, err := st.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := raiseCompat(ctx, tx, version); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations (version) VALUES (?)`, version); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	inTx("0098_future_additive")
	if got := marker(); got != "2.0.0" {
		t.Errorf("after a non-breaking migration: %s, want 2.0.0", got)
	}
	inTx("0099_future_breaking")
	if got := marker(); got != "9.1.0" {
		t.Errorf("after a breaking migration: %s, want 9.1.0", got)
	}
	mustExec(t, st.db, `UPDATE tessera_compat SET min_version = '9.5.0'`)
	minReader["0100_future_old"] = "3.0.0"
	t.Cleanup(func() { delete(minReader, "0100_future_old") })
	inTx("0100_future_old")
	if got := marker(); got != "9.5.0" {
		t.Errorf("the marker went down to %s", got)
	}
	// compatSteps registers 0035 and later breaking migrations only.
	steps := compatSteps()
	if steps[compatVersion] == nil || steps["0099_future_breaking"] == nil || steps["0098_future_additive"] != nil || steps["0032_session_token_hash"] != nil {
		t.Errorf("compat steps: %v", keys(steps))
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// A backup whose marker names a newer version is refused at restore, as a
// newer backup; one whose marker this version meets is checked as before.
func TestCheckRestoreForMarker(t *testing.T) {
	path, st := migratedDB(t)
	ctx := context.Background()
	if err := CheckRestoreFor(ctx, path, "2.1.3"); err != nil {
		t.Fatalf("own backup refused: %v", err)
	}
	mustExec(t, st.db, `UPDATE tessera_compat SET min_version = '9.0.0'`)
	err := CheckRestoreFor(ctx, path, "2.1.3")
	var needs *NeedsNewerError
	if !errors.As(err, &needs) || needs.Needs != "9.0.0" || !errors.Is(err, ErrNewerSchema) || !errors.Is(err, ErrNeedsNewer) {
		t.Errorf("marker 9.0.0 → %v", err)
	}
	if err := CheckRestoreFor(ctx, path, "9.0.0"); err != nil {
		t.Errorf("a version that meets the marker → %v", err)
	}
}
