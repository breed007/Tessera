package app

import (
	"context"
	"encoding/json"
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

	"github.com/breed007/Tessera/internal/release"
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
	// reuse is a backup an earlier attempt at the same upgrade took, still
	// the database as it is (the attempt failed, nothing changed since).
	reuse string
	// taken is the backup this run took or reused, for recordRetry.
	taken string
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
	// Before anything opens the file, even read-only.
	retry, retryOK := readRetry(path)
	c, ok, err := sqlite.ReadCompat(ctx, path)
	if errors.Is(err, sqlite.ErrBadMarker) {
		return nil, Refused(fmt.Errorf("app: %s: %w. Tessera cannot tell which versions may run this database, so it changed nothing. "+
			"Put back a copy of the database from before it was edited, such as one in %s (see \"Recovering a damaged database\" in the README)",
			path, err, filepath.Join(filepath.Dir(path), backupsDirName)))
	}
	if err != nil {
		return nil, storeFailed("open", dsn, err)
	}
	if !ok {
		return nil, nil
	}
	// The compiled release, never the display version a build flag sets
	// (a Docker build says "docker"): see package release.
	if err := c.CheckCompat(release.Version); err != nil {
		var needs *sqlite.NeedsNewerError
		if !errors.As(err, &needs) {
			return nil, Refused(fmt.Errorf("app: the database %s: %w", path, err))
		}
		return nil, Refused(fmt.Errorf("app: the database %s was upgraded by a newer version of Tessera and %w. Nothing was changed. "+
			"Install Tessera %s or later, or put back a copy from before that upgrade: Tessera keeps one in %s before each upgrade "+
			"(see \"Pre-upgrade backups\" in the README)",
			path, err, needs.Needs, filepath.Join(filepath.Dir(path), backupsDirName)))
	}
	if len(c.Unknown) > 0 {
		log.Info("database: a newer version of Tessera has used this database; this version can still run it",
			"needs", c.MinVersion, "unknown_migrations", strings.Join(c.Unknown, ","))
	}
	plan := &upgradePlan{path: path, compat: c, pending: len(c.Pending) > 0}
	if plan.pending && retryOK && retry.From == fromOf(c) && retry.State == fileState(path) {
		if fi, err := os.Lstat(filepath.Join(filepath.Dir(path), backupsDirName, retry.Backup)); err == nil && fi.Mode().IsRegular() && preUpgradeName.MatchString(retry.Backup) {
			plan.reuse = retry.Backup
		}
	}
	return plan, nil
}

// fromOf is the starting point a pre-upgrade backup is named after: the
// number of the last migration the database had.
func fromOf(c sqlite.Compat) string { return strings.SplitN(c.LastApplied, "_", 2)[0] }

// retryState is what a failed upgrade leaves in backups/ so the next
// attempt can tell its backup still matches the database: written after
// the store closed, with the file sizes and times as they were then.
type retryState struct {
	Backup string `json:"backup"` // file name in backups/
	From   string `json:"from"`
	State  string `json:"state"` // fileState of the database
}

const retryFile = ".tessera-pre-upgrade-retry.json"

// fileState is the size and modification time of the database and its
// -wal. Any write to the database since changes one of them.
func fileState(path string) string {
	var b strings.Builder
	for _, sfx := range []string{"", "-wal"} {
		if fi, err := os.Stat(path + sfx); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", sfx, fi.Size(), fi.ModTime().UnixNano())
		} else {
			fmt.Fprintf(&b, "%s:none;", sfx)
		}
	}
	return b.String()
}

func readRetry(path string) (retryState, bool) {
	b, err := os.ReadFile(filepath.Join(filepath.Dir(path), backupsDirName, retryFile))
	if err != nil {
		return retryState{}, false
	}
	var r retryState
	if json.Unmarshal(b, &r) != nil || r.Backup == "" {
		return retryState{}, false
	}
	return r, true
}

// recordRetry is called after a migration failed and the store closed:
// the backup this run took (or reused) is still the database as it is,
// and the next attempt may reuse it instead of taking another.
func recordRetry(plan *upgradePlan, log *slog.Logger) {
	if plan == nil || plan.taken == "" {
		return
	}
	dir := filepath.Join(filepath.Dir(plan.path), backupsDirName)
	b, _ := json.Marshal(retryState{Backup: plan.taken, From: fromOf(plan.compat), State: fileState(plan.path)})
	tf, err := tmpfiles.Create(dir, tmpfiles.Status)
	if err != nil {
		log.Warn("database: could not record the backup for the next attempt", "err", err)
		return
	}
	_, werr := tf.Write(b)
	if cerr := tf.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tf.Name(), filepath.Join(dir, retryFile))
	}
	if werr != nil {
		_ = os.Remove(tf.Name())
		log.Warn("database: could not record the backup for the next attempt", "err", werr)
	}
}

// clearRetry forgets a failed attempt once the migrations have applied.
func clearRetry(plan *upgradePlan) {
	if plan != nil {
		_ = os.Remove(filepath.Join(filepath.Dir(plan.path), backupsDirName, retryFile))
	}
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
	if err := backupsDir(dir, log); err != nil {
		return "", 0, err
	}
	tmpfiles.RemoveLeftovers(dir, log)
	if plan.reuse != "" {
		fi, err := os.Stat(filepath.Join(dir, plan.reuse))
		if err == nil {
			rel := filepath.Join(backupsDirName, plan.reuse)
			plan.taken = plan.reuse
			log.Info("database: reusing the backup an earlier attempt at this upgrade took; the database has not changed since",
				"file", rel, "size", restorestatus.Size(fi.Size()))
			return rel, fi.Size(), nil
		}
	}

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
	from := fromOf(plan.compat)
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
	plan.taken = name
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

// backupsDir makes sure dir is a real directory only the service user can
// use: created 0700 when missing, and narrowed to 0700 when group or other
// users can write it (as the TMPDIR checks refuse a shared directory, but
// this folder is Tessera's own). A symbolic link, or anything else that is
// not a directory, is refused (exit 78): retrying cannot fix it.
func backupsDir(dir string, log *slog.Logger) error {
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(dir, 0o700); err != nil {
			return fmt.Errorf("app: create %s for the backup taken before upgrading: %w. Nothing was migrated", dir, err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("app: back up the database before upgrading: %w. Nothing was migrated", err)
	case fi.Mode()&fs.ModeSymlink != 0:
		return Refused(fmt.Errorf("app: %s is a symbolic link; Tessera keeps its pre-upgrade backups only in a real directory there. "+
			"Replace the link with a directory (move what it points to, if you want it there). Nothing was migrated", dir))
	case !fi.IsDir():
		return Refused(fmt.Errorf("app: %s is a file, not a directory; Tessera keeps its pre-upgrade backups in a directory of that name. "+
			"Move the file aside. Nothing was migrated", dir))
	}
	if fi.Mode().Perm()&0o022 != 0 {
		if err := os.Chmod(dir, fi.Mode().Perm()&^0o077); err != nil {
			return Refused(fmt.Errorf("app: %s can be written by other users (mode %04o) and Tessera could not change that: %w. "+
				"Make it 0700 and owned by the user Tessera runs as. Nothing was migrated", dir, fi.Mode().Perm(), err))
		}
		log.Warn("database: the backups folder could be written by other users; made it private", "dir", dir, "was", fmt.Sprintf("%04o", fi.Mode().Perm()))
	}
	return nil
}

// prunePreUpgrade keeps the newest keepPreUpgrade pre-upgrade backups in
// dir, and also the newest one from each starting migration, so repeated
// attempts at one upgrade can never push out the only copy from an
// earlier version. Only regular files named exactly as preUpgradeBackup
// names them are considered; anything else in the folder is never
// touched.
func prunePreUpgrade(dir string, log *slog.Logger) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type copyFile struct{ name, from, stamp string }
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
		copies = append(copies, copyFile{e.Name(), e.Name()[len("tessera-pre-") : len("tessera-pre-")+4], e.Name()[len("tessera-pre-0000-"):]})
	}
	sort.Slice(copies, func(i, j int) bool {
		if copies[i].stamp != copies[j].stamp {
			return copies[i].stamp > copies[j].stamp
		}
		return copies[i].name > copies[j].name
	})
	seen := map[string]bool{}
	for i, c := range copies {
		newestOfItsKind := !seen[c.from]
		seen[c.from] = true
		if i < keepPreUpgrade || newestOfItsKind {
			continue
		}
		if err := os.Remove(filepath.Join(dir, c.name)); err == nil {
			log.Info("database: removed an old pre-upgrade backup", "file", filepath.Join(backupsDirName, c.name))
		}
	}
}
