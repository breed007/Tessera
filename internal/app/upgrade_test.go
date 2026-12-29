package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/store/sqlite"
)

// legacyInstall is a data directory whose database 2.1.2 left: migrated to
// 0033, with n observations.
func legacyInstall(t *testing.T, n int) (dir, dsn string) {
	t.Helper()
	dir = t.TempDir()
	dsn = filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, n)
	sqlExec(t, dsn,
		`DELETE FROM schema_migrations WHERE version IN ('0034_orphan_repair', '0035_compat')`,
		`DROP TABLE tessera_compat`)
	return dir, dsn
}

func sqlExec(t *testing.T, path string, stmts ...string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// snapshots lists the pre-upgrade backups in dir/backups, oldest first.
func snapshots(t *testing.T, dir string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "backups", "tessera-pre-*"))
	sort.Strings(m)
	return m
}

// treeHash is the names and contents of every file under dir but the
// data-directory lock, which every start takes before it reads anything.
func treeHash(t *testing.T, dir string) string {
	t.Helper()
	h := sha256.New()
	_ = filepath.Walk(dir, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if filepath.Base(p) == "tessera.lock" {
			return nil
		}
		h.Write([]byte(p))
		if fi.Mode().IsRegular() {
			b, _ := os.ReadFile(p)
			h.Write(b)
		}
		return nil
	})
	return string(h.Sum(nil))
}

// A start or `tessera migrate` with migrations to apply first copies the
// database into backups/, owner-only, and the copy restores.
func TestPreUpgradeBackup(t *testing.T) {
	for _, how := range []string{"migrate", "start"} {
		t.Run(how, func(t *testing.T) {
			dir, _ := legacyInstall(t, 4)
			cfg := daemonConfig(dir, "127.0.0.1:0")
			var logged bytes.Buffer
			log := slog.New(slog.NewTextHandler(&logged, nil))
			if how == "migrate" {
				res, err := Migrate(context.Background(), cfg, log)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.HasPrefix(res.Backup, "backups/tessera-pre-0033-") || res.BackupSize == 0 {
					t.Errorf("result %+v", res)
				}
			} else {
				a, err := NewDaemon(context.Background(), cfg, log)
				if err != nil {
					t.Fatal(err)
				}
				a.Close()
			}
			got := snapshots(t, dir)
			if len(got) != 1 || !preUpgradeName.MatchString(filepath.Base(got[0])) {
				t.Fatalf("snapshots %v", got)
			}
			if !strings.Contains(logged.String(), "backed up before upgrading") || !strings.Contains(logged.String(), "file=backups/tessera-pre-0033-") {
				t.Errorf("not logged:\n%s", logged.String())
			}
			if runtime.GOOS != "windows" {
				if fi, _ := os.Stat(got[0]); fi.Mode().Perm() != 0o600 {
					t.Errorf("snapshot mode %v", fi.Mode().Perm())
				}
				if fi, _ := os.Stat(filepath.Join(dir, "backups")); fi.Mode().Perm() != 0o700 {
					t.Errorf("backups mode %v", fi.Mode().Perm())
				}
			}
			// The copy is the database as it was before the upgrade, and a
			// restore takes it.
			c, ok, err := sqlite.ReadCompat(context.Background(), got[0])
			if err != nil || !ok || c.LastApplied != "0033_two_step" {
				t.Errorf("snapshot history %+v %v %v", c, ok, err)
			}
			if got := observationCount(t, got[0]); got != 4 {
				t.Errorf("snapshot holds %d observations, want 4", got)
			}
			if err := sqlite.CheckRestoreFor(context.Background(), got[0], Version); err != nil {
				t.Errorf("the snapshot cannot be restored: %v", err)
			}

			// Nothing pending: no second copy.
			if _, err := Migrate(context.Background(), cfg, log); err != nil {
				t.Fatal(err)
			}
			if n := len(snapshots(t, dir)); n != 1 {
				t.Errorf("%d snapshots after a run with nothing to migrate", n)
			}
		})
	}
}

// A new install has nothing to back up.
func TestNoBackupForANewInstall(t *testing.T) {
	dir := t.TempDir()
	res, err := Migrate(context.Background(), daemonConfig(dir, "127.0.0.1:0"), quiet)
	if err != nil {
		t.Fatal(err)
	}
	if res.Backup != "" || exists(filepath.Join(dir, "backups")) {
		t.Errorf("a new install was backed up: %+v", res)
	}
}

// Only the newest three pre-upgrade backups are kept, and nothing else in
// backups/ is touched, whatever its name.
func TestPreUpgradeRetention(t *testing.T) {
	dir, _ := legacyInstall(t, 1)
	b := filepath.Join(dir, "backups")
	if err := os.Mkdir(b, 0o700); err != nil {
		t.Fatal(err)
	}
	put := func(name string) string {
		p := filepath.Join(b, name)
		if err := os.WriteFile(p, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := []string{
		put("tessera-pre-0033-20250101T000000Z.db"),
		put("tessera-pre-0020-20250201T000000Z.db"), // an older migration, a later time
		put("tessera-pre-0033-20250301T000000Z.db"),
	}
	foreign := []string{
		put("notes.txt"),
		put("tessera-pre-0033-20240101T000000Z.db.bak"),
		put("tessera-pre-33-20240101T000000Z.db"),
		put("tessera-backup-2026-12-29-0100.db"),
		put("my-tessera-pre-0033-20240101T000000Z.db"),
	}
	if err := os.Mkdir(filepath.Join(b, "tessera-pre-0001-20200101T000000Z.db"), 0o700); err != nil { // a directory with the name
		t.Fatal(err)
	}
	if _, err := Migrate(context.Background(), daemonConfig(dir, "127.0.0.1:0"), quiet); err != nil {
		t.Fatal(err)
	}
	if exists(old[0]) {
		t.Error("the oldest backup was kept")
	}
	for _, p := range old[1:] {
		if !exists(p) {
			t.Errorf("%s removed", filepath.Base(p))
		}
	}
	for _, p := range foreign {
		if !exists(p) {
			t.Errorf("foreign file %s removed", filepath.Base(p))
		}
	}
	if !exists(filepath.Join(b, "tessera-pre-0001-20200101T000000Z.db")) {
		t.Error("a directory named like a backup was removed")
	}
	kept := 0
	for _, p := range snapshots(t, dir) {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && preUpgradeName.MatchString(filepath.Base(p)) {
			kept++
		}
	}
	if kept != 3 {
		t.Errorf("%d pre-upgrade backups kept, want 3: %v", kept, snapshots(t, dir))
	}
}

// A disk without room for the copy stops the upgrade with the retryable
// exit status, the figures, and nothing migrated.
func TestPreUpgradeBackupDiskFull(t *testing.T) {
	dir, dsn := legacyInstall(t, 1)
	orig := freeFor
	t.Cleanup(func() { freeFor = orig })
	freeFor = func(string) (int64, bool) { return 1 << 20, true }
	_, err := Migrate(context.Background(), daemonConfig(dir, "127.0.0.1:0"), quiet)
	if err == nil || errors.Is(err, ErrConfig) || !errors.Is(err, errNoBackupSpace) {
		t.Fatalf("err = %v, want a retryable no-space error", err)
	}
	for _, want := range []string{"needs about", "1.0 MB is free", "Free at least", "Nothing was migrated"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q missing from %q", want, err)
		}
	}
	c, _, _ := sqlite.ReadCompat(context.Background(), dsn)
	if len(c.Pending) != 2 {
		t.Errorf("migrated anyway: pending %v", c.Pending)
	}
	if n := len(snapshots(t, dir)); n != 0 {
		t.Errorf("%d snapshots", n)
	}
}

// A crash after the copy is written but before it is named leaves no file
// with a backup's name, and nothing migrated; the next run takes the copy.
func TestPreUpgradeBackupCrash(t *testing.T) {
	dir, dsn := legacyInstall(t, 1)
	snapshotCrash = func() bool { return true }
	t.Cleanup(func() { snapshotCrash = nil })
	if _, err := Migrate(context.Background(), daemonConfig(dir, "127.0.0.1:0"), quiet); err == nil {
		t.Fatal("no error")
	}
	if n := len(snapshots(t, dir)); n != 0 {
		t.Errorf("a partial copy has a backup's name: %v", snapshots(t, dir))
	}
	if c, _, _ := sqlite.ReadCompat(context.Background(), dsn); len(c.Pending) != 2 {
		t.Errorf("migrated after a failed backup: pending %v", c.Pending)
	}
	snapshotCrash = nil
	if _, err := Migrate(context.Background(), daemonConfig(dir, "127.0.0.1:0"), quiet); err != nil {
		t.Fatal(err)
	}
	if n := len(snapshots(t, dir)); n != 1 {
		t.Errorf("%d snapshots after the retry", n)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "backups", ".tessera-tmp-*")); len(m) != 0 {
		t.Errorf("temporary files left: %v", m)
	}
}

// A database a newer version marked as needing it refuses to start or
// migrate, exit 78, with both versions and the next step, and nothing in
// the data directory changes.
func TestTooOldBinaryRefuses(t *testing.T) {
	for _, how := range []string{"migrate", "start"} {
		t.Run(how, func(t *testing.T) {
			dir := t.TempDir()
			dsn := filepath.Join(dir, "tessera.db")
			tesseraDB(t, dsn, 2)
			sqlExec(t, dsn, `UPDATE tessera_compat SET min_version = '9.0.0'`, `INSERT INTO schema_migrations (version) VALUES ('0099_from_the_future')`)
			cfg := daemonConfig(dir, "127.0.0.1:0")
			before := treeHash(t, dir)
			var err error
			if how == "migrate" {
				_, err = Migrate(context.Background(), cfg, quiet)
			} else {
				var a *App
				if a, err = NewDaemon(context.Background(), cfg, quiet); err == nil {
					a.Close()
				}
			}
			if !errors.Is(err, ErrConfig) || !errors.Is(err, sqlite.ErrNeedsNewer) {
				t.Fatalf("err = %v, want a refusal", err)
			}
			for _, want := range []string{"needs Tessera 9.0.0 or later", "this is " + Version, "Install Tessera 9.0.0 or later", filepath.Join(dir, "backups"), "Nothing was changed"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q missing from %q", want, err)
				}
			}
			if treeHash(t, dir) != before {
				t.Error("the data directory changed")
			}
		})
	}
}

// A newer version's migration that did not raise the marker leaves a
// database this version still runs, with a note in the log.
func TestNewerNonBreakingMigrationRuns(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "tessera.db")
	tesseraDB(t, dsn, 2)
	sqlExec(t, dsn, `INSERT INTO schema_migrations (version) VALUES ('0099_from_the_future')`)
	var logged bytes.Buffer
	a, err := NewDaemon(context.Background(), daemonConfig(dir, "127.0.0.1:0"), slog.New(slog.NewTextHandler(&logged, nil)))
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	a.Close()
	if !strings.Contains(logged.String(), "a newer version of Tessera has used this database") || !strings.Contains(logged.String(), "0099_from_the_future") {
		t.Errorf("not logged:\n%s", logged.String())
	}
	if n := len(snapshots(t, dir)); n != 0 {
		t.Errorf("backed up with nothing to migrate: %d", n)
	}
}
