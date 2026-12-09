package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/breed007/Tessera/internal/diff"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// Exit statuses for `tessera diff`, so it can gate a script.
const (
	diffSame   = 0
	diffDiffer = 1
	diffError  = 2
)

// Schema milestones the comparison depends on. Migrations are applied in order
// and never skipped, so a database's applied count says which columns its
// stored entities were written with.
const (
	migrationsWithOSVersion  = 19 // 0019_host_os_version
	migrationsWithProvenance = 20 // 0020_host_identification_provenance
)

// cmdDiff replays a database's observation log with this build's reconciler and
// compares the result with the entities stored in that database, or with
// another build's replay of the same log (-against).
//
// The input is never written. It is opened read-only, copied byte for byte into
// a private temporary directory, and only the copy is migrated and read; the
// copy is deleted on exit. SQLite never opens the input file itself, so no
// -wal or -shm file appears beside it.
func cmdDiff(args []string) error {
	code, err := diffMain(args, os.Stdout)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return err
	case err != nil:
		return exitStatus{code: code, err: fmt.Errorf("diff: %w", err)}
	case code != diffSame:
		return exitStatus{code: code}
	}
	return nil
}

// exitStatus carries a specific process exit status out of a subcommand. err
// is printed when set; a nil err exits quietly with the status.
type exitStatus struct {
	code int
	err  error
}

func (e exitStatus) Error() string {
	if e.err == nil {
		return fmt.Sprintf("exit status %d", e.code)
	}
	return e.err.Error()
}

func (e exitStatus) Unwrap() error { return e.err }

func diffMain(args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	dbPath := fs.String("db", "", "database to replay (a copy, never the live file); opened read-only")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	against := fs.String("against", "", "compare with this tessera binary's replay of the same log instead of the stored entities")
	replayOnly := fs.Bool("replay", false, "print this build's replay as JSON and exit (what -against reads from the other binary)")
	if err := fs.Parse(args); err != nil {
		return diffError, err
	}
	if *dbPath == "" {
		return diffError, errors.New("-db is required")
	}
	if *replayOnly && *against != "" {
		return diffError, errors.New("-replay and -against cannot be combined")
	}
	ctx := context.Background()

	work, err := os.MkdirTemp("", "tessera-diff-")
	if err != nil {
		return diffError, err
	}
	defer os.RemoveAll(work)
	copyPath := filepath.Join(work, "replay.db")
	if err := copyDatabase(*dbPath, copyPath); err != nil {
		return diffError, err
	}

	st, err := sqlite.Open(copyPath)
	if err != nil {
		return diffError, err
	}
	defer st.Close()
	applied, err := st.AppliedMigrations(ctx)
	if err != nil {
		return diffError, fmt.Errorf("%s is not a Tessera database: %w", *dbPath, err)
	}
	if err := st.Migrate(ctx); err != nil {
		return diffError, fmt.Errorf("migrate the temporary copy: %w", err)
	}

	mine, err := replayDatabase(ctx, st)
	if err != nil {
		return diffError, err
	}
	if *replayOnly {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(mine); err != nil {
			return diffError, err
		}
		return diffSame, nil
	}

	var before []diff.Host
	var opt diff.Options
	baseline := "stored"
	if *against != "" {
		baseline = "against"
		other, err := replayWith(ctx, *against, *dbPath)
		if err != nil {
			return diffError, err
		}
		before = other.Hosts
	} else {
		snap, err := st.LoadEntities(ctx)
		if err != nil {
			return diffError, err
		}
		before = diff.FromSnapshot(snap)
		// Columns added after the stored entities were written read back empty;
		// comparing them would report every host as changed.
		opt.SkipOSVersion = applied < migrationsWithOSVersion
		opt.SkipProvenance = applied < migrationsWithProvenance
	}

	rep := diff.Compare(before, mine.Hosts, opt)
	rep.Baseline = baseline
	rep.Now = mine.Now
	rep.Observations = mine.Observations
	if *asJSON {
		err = diff.WriteJSON(stdout, rep)
	} else {
		err = diff.WriteText(stdout, rep)
	}
	if err != nil {
		return diffError, err
	}
	if rep.Empty() {
		return diffSame, nil
	}
	return diffDiffer, nil
}

// replayDatabase folds the log with this build's reconciler. The clock is
// pinned to the newest observation in the log, not the wall clock: confidence
// decays with age, so a replay against time.Now would change from one minute to
// the next and two builds run a second apart would disagree. The daemon
// reconciles every 30 seconds, so its stored entities were written at most a
// moment after that observation on a log that is still being fed.
func replayDatabase(ctx context.Context, st *sqlite.Store) (diff.Replay, error) {
	var now time.Time
	newest, err := st.RecentObservations(ctx, 1)
	if err != nil {
		return diff.Replay{}, err
	}
	if len(newest) == 1 {
		now = newest[0].ObservedAt.UTC()
	}
	count, err := st.CountObservations(ctx)
	if err != nil {
		return diff.Replay{}, err
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	recon := reconcile.New(st, quiet, reconcile.Params{Now: func() time.Time { return now }})
	snap, err := recon.Replay(ctx)
	if err != nil {
		return diff.Replay{}, err
	}
	return diff.Replay{
		Schema:       diff.SchemaVersion,
		Build:        fmt.Sprintf("%s (build %s)", version, buildNumber),
		Now:          now,
		Observations: count,
		Hosts:        diff.FromSnapshot(snap),
	}, nil
}

// replayWith runs another tessera binary's `diff -replay` on the same input and
// reads its result. The other binary does its own read-only copy, so the input
// is still never written. Builds older than this one have no machine-readable
// replay, so -against works only with builds that have `tessera diff`.
func replayWith(ctx context.Context, bin, dbPath string) (diff.Replay, error) {
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "diff", "-replay", "-db", dbPath)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return diff.Replay{}, fmt.Errorf("-against %s: %w: %s (the other binary must be a build with `tessera diff -replay`)",
			bin, err, bytes.TrimSpace(errb.Bytes()))
	}
	var r diff.Replay
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		return diff.Replay{}, fmt.Errorf("-against %s: unreadable replay output: %w", bin, err)
	}
	if r.Schema != diff.SchemaVersion {
		return diff.Replay{}, fmt.Errorf("-against %s: replay schema %d, this build reads %d", bin, r.Schema, diff.SchemaVersion)
	}
	return r, nil
}

// copyDatabase copies src (opened read-only) to dst. A -wal file beside src is
// copied too, so a database taken without a checkpoint still replays complete;
// SQLite folds it into the copy, never into the original.
func copyDatabase(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", src)
	}
	if err := copyFile(src, dst); err != nil {
		return err
	}
	if _, err := os.Stat(src + "-wal"); err == nil {
		return copyFile(src+"-wal", dst+"-wal")
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
