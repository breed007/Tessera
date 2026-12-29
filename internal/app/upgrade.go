package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/store/sqlite"
	"github.com/breed007/Tessera/internal/tmpfiles"
)

// Before a start or `tessera migrate` changes the database, two things are
// settled: whether this version may run it at all (the oldest-reader
// marker a newer version may have raised), and, when there are migrations
// to apply, a copy of it as it was, in <data dir>/backups.

const (
	backupsDirName = "backups"
	// keepPreUpgrade is how many pre-upgrade backups are kept.
	keepPreUpgrade = 3
)

// preUpgradeName matches exactly the names preUpgradeBackup gives its
// files. Retention removes only these.
var preUpgradeName = regexp.MustCompile(`^tessera-pre-[0-9]{4}-[0-9]{8}T[0-9]{6}Z\.db$`)

// upgradePlan is what checkUpgrade found.
type upgradePlan struct {
	path    string        // the database file
	compat  sqlite.Compat // its marker and history
	pending bool          // it exists and has migrations to apply
}

// checkUpgrade reads the database at dsn without writing anything and
// refuses it (exit 78) when its marker names a version newer than this
// one. A database a newer version used without raising the marker runs,
// with a note in the log. It returns nil for an in-memory database, a
// missing or empty file, or one with no migration history yet.
func checkUpgrade(ctx context.Context, dsn string, log *slog.Logger) (*upgradePlan, error) {
	path, ok := sqlite.DatabaseFile(dsn)
	if !ok {
		return nil, nil
	}
	c, ok, err := sqlite.ReadCompat(ctx, path)
	if err != nil {
		return nil, storeFailed("open", dsn, err)
	}
	if !ok {
		return nil, nil
	}
	if err := c.CheckCompat(Version); err != nil {
		var needs *sqlite.NeedsNewerError
		errors.As(err, &needs)
		return nil, Refused(fmt.Errorf("app: the database %s was upgraded by a newer version of Tessera and %w. Nothing was changed. "+
			"Install Tessera %s or later, or put back a copy from before that upgrade: Tessera keeps one in %s before each upgrade "+
			"(see \"Pre-upgrade backups\" in the README)",
			path, err, needs.Needs, filepath.Join(filepath.Dir(path), backupsDirName)))
	}
	if len(c.Unknown) > 0 {
		log.Info("database: a newer version of Tessera has used this database; this version can still run it",
			"needs", c.MinVersion, "unknown_migrations", strings.Join(c.Unknown, ","))
	}
	return &upgradePlan{path: path, compat: c, pending: len(c.Pending) > 0}, nil
}

// errNoBackupSpace is a pre-upgrade backup the disk has no room for.
var errNoBackupSpace = errors.New("not enough disk space for the backup taken before upgrading")

// freeFor is restorestatus.Free; tests replace it to fake a small disk.
var freeFor = restorestatus.Free

// snapshotCrash, when set by a test, stops preUpgradeBackup after the
// temporary copy is written and before it gets its name, as a crash would.
var snapshotCrash func() bool

// preUpgradeBackup copies the database into backups/ before migrations
// are applied, and keeps the newest keepPreUpgrade of these copies. It
// returns the copy's name relative to the data directory and its size.
// Nothing is migrated when it fails: the error is the retryable kind
// (exit 1), since freeing space or fixing the directory lets the next
// start go on.
func preUpgradeBackup(ctx context.Context, st *sqlite.Store, plan *upgradePlan, log *slog.Logger) (string, int64, error) {
	dataDir := filepath.Dir(plan.path)
	dir := filepath.Join(dataDir, backupsDirName)
	fail := func(err error) (string, int64, error) {
		return "", 0, fmt.Errorf("app: back up the database before upgrading: %w. Nothing was migrated", err)
	}
	if fi, err := os.Lstat(dir); err == nil {
		if !fi.IsDir() {
			return fail(fmt.Errorf("%s is not a directory", dir))
		}
	} else if errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return fail(err)
		}
	} else {
		return fail(err)
	}
	tmpfiles.RemoveLeftovers(dir, log)

	// About the database's size, with its -wal, plus a margin for the
	// copy's own overhead.
	var size int64
	for _, sfx := range []string{"", "-wal"} {
		if fi, err := os.Stat(plan.path + sfx); err == nil {
			size += fi.Size()
		}
	}
	need := size + max(size/10, 8<<20)
	if free, ok := freeFor(dir); ok && free < need {
		return "", 0, fmt.Errorf("app: %w: it needs about %s free in %s, and %s is free. Free at least %s more on that disk, then start Tessera again. Nothing was migrated",
			errNoBackupSpace, restorestatus.Size(need), dir, restorestatus.Size(free), restorestatus.Size(need-free))
	}

	tf, err := tmpfiles.Create(dir, tmpfiles.Snapshot)
	if err != nil {
		return fail(err)
	}
	tmp := tf.Name()
	_ = tf.Close()
	defer os.Remove(tmp) // a no-op once renamed
	if err := st.Backup(ctx, tmp); err != nil {
		if c := restorestatus.ClassifyAt(err, dir, need); c.Reason == "disk_full" {
			return "", 0, fmt.Errorf("app: %w: %s Nothing was migrated", errNoBackupSpace, c.Message)
		}
		return fail(err)
	}
	if err := syncFile(tmp); err != nil {
		return fail(err)
	}
	if snapshotCrash != nil && snapshotCrash() {
		return fail(errors.New("stopped by a test"))
	}
	from := strings.SplitN(plan.compat.LastApplied, "_", 2)[0]
	// Never replace an earlier copy: two upgrades in one second take the
	// next free second.
	now := time.Now().UTC()
	var name, final string
	for i := 0; ; i++ {
		name = fmt.Sprintf("tessera-pre-%s-%s.db", from, now.Add(time.Duration(i)*time.Second).Format("20060102T150405Z"))
		final = filepath.Join(dir, name)
		if _, err := os.Lstat(final); errors.Is(err, fs.ErrNotExist) {
			break
		}
	}
	if err := os.Rename(tmp, final); err != nil {
		return fail(err)
	}
	if err := syncDir(dir); err != nil {
		return fail(err)
	}
	fi, err := os.Stat(final)
	if err != nil {
		return fail(err)
	}
	rel := filepath.Join(backupsDirName, name)
	log.Info("database: backed up before upgrading", "file", rel, "size", restorestatus.Size(fi.Size()))
	prunePreUpgrade(dir, log)
	return rel, fi.Size(), nil
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// prunePreUpgrade keeps the newest keepPreUpgrade pre-upgrade backups in
// dir. Only regular files named exactly as preUpgradeBackup names them are
// considered; anything else in the folder is never touched.
func prunePreUpgrade(dir string, log *slog.Logger) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type copyFile struct{ name, stamp string }
	var copies []copyFile
	for _, e := range entries {
		if !preUpgradeName.MatchString(e.Name()) {
			continue
		}
		fi, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		// tessera-pre-NNNN-<stamp>.db: order by the time, not the migration.
		copies = append(copies, copyFile{e.Name(), e.Name()[len("tessera-pre-0000-"):]})
	}
	sort.Slice(copies, func(i, j int) bool {
		if copies[i].stamp != copies[j].stamp {
			return copies[i].stamp > copies[j].stamp
		}
		return copies[i].name > copies[j].name
	})
	for _, c := range copies[min(len(copies), keepPreUpgrade):] {
		if err := os.Remove(filepath.Join(dir, c.name)); err == nil {
			log.Info("database: removed an old pre-upgrade backup", "file", filepath.Join(backupsDirName, c.name))
		}
	}
}
