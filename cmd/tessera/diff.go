package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/breed007/Tessera/internal/config"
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

// Values of -config that are not paths.
const (
	configAuto = "auto" // the standard path if it exists, else built-in defaults
	configNone = "none" // built-in defaults
)

// Package variables so tests can make them small or point them elsewhere.
var (
	// standardConfigPath is where the packages install the config file.
	standardConfigPath = "/etc/tessera/config.yaml"
	// maxReplayBytes caps what -against reads from the other binary. A replay
	// is about a kilobyte per host; 64 MiB is tens of thousands of hosts, and a
	// binary that prints more than that is not printing a replay.
	maxReplayBytes int64 = 64 << 20
	// copyAttempts bounds how often a copy is retried when the input changes
	// while it is read; copyHook runs after each copy, before the recheck.
	copyAttempts = 5
	copyHook     func(attempt int)
)

// cmdDiff replays a database's observation log with this build's reconciler and
// compares the result with the entities stored in that database, or with
// another build's replay of the same log (-against).
//
// The input is never written. It is opened read-only, copied byte for byte into
// a private temporary directory, and only the copy is migrated and read; the
// copy is deleted on exit, including on SIGINT or SIGTERM. SQLite never opens
// the input file itself, so no -wal or -shm file appears beside it.
func cmdDiff(args []string) error {
	// An interrupt cancels the context instead of killing the process, so the
	// deferred cleanup runs and an -against child is stopped, not orphaned.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code, err := diffMain(ctx, args, os.Stdout)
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

func diffMain(ctx context.Context, args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	dbPath := fs.String("db", "", "database to replay (a copy, never the live file); opened read-only")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	against := fs.String("against", "", "compare with this tessera binary's replay of the same log instead of the stored entities")
	timeout := fs.Duration("against-timeout", 10*time.Minute, "how long the -against binary may take")
	configFlag := fs.String("config", configAuto, `config file whose reconcile: thresholds the replay uses; "auto" reads `+standardConfigPath+` if it exists, "none" uses the built-in defaults`)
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
	params, configUsed, err := resolveThresholds(*configFlag)
	if err != nil {
		return diffError, err
	}

	work, err := os.MkdirTemp("", "tessera-diff-")
	if err != nil {
		return diffError, err
	}
	defer os.RemoveAll(work)
	copyPath := filepath.Join(work, "replay.db")
	if err := copyDatabase(ctx, *dbPath, copyPath); err != nil {
		return diffError, err
	}

	st, err := sqlite.Open(copyPath)
	if err != nil {
		return diffError, err
	}
	defer st.Close()
	applied, unknown, err := st.InspectSchema(ctx)
	if err != nil {
		return diffError, fmt.Errorf("%s: %w", *dbPath, err)
	}
	// A database migrated by a newer build has columns and meanings this build
	// cannot see. Replaying it would compare an old reading of a new schema and
	// call the result "no differences". This matters most in the review flow,
	// where an older build is run -against a database the new one migrated.
	if len(unknown) > 0 {
		return diffError, fmt.Errorf("%s was written by a newer build (migrations this build does not know: %s)",
			*dbPath, strings.Join(unknown, ", "))
	}
	if err := st.Migrate(ctx); err != nil {
		return diffError, fmt.Errorf("migrate the temporary copy: %w", err)
	}

	mine, err := replayDatabase(ctx, st, params)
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
		other, err := replayWith(ctx, *against, *dbPath, configUsed, *timeout)
		if err != nil {
			return diffError, err
		}
		if other.Observations != mine.Observations {
			return diffError, fmt.Errorf("-against replayed %d observations, this build %d: the two did not read the same log",
				other.Observations, mine.Observations)
		}
		if other.Thresholds != mine.Thresholds {
			return diffError, fmt.Errorf("-against used reconcile thresholds %+v, this build %+v: winners would differ for that reason alone",
				other.Thresholds, mine.Thresholds)
		}
		before = other.Hosts
		opt.SkipVendor = !slices.Contains(other.Fields, diff.FieldVendor)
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
	rep.Thresholds = mine.Thresholds
	if mine.SharedDeviceIDs != nil {
		rep.SharedDeviceIDs = mine.SharedDeviceIDs
	}
	rep.ThresholdsFrom = "built-in defaults"
	if configUsed != configNone {
		rep.ThresholdsFrom = configUsed
	}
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

// resolveThresholds turns -config into reconcile thresholds and the concrete
// value to hand an -against binary (a path or "none"), so both sides replay
// with the same settings. The half-life decides contests, not only the
// confidence shown, so a replay on the wrong thresholds reports changes that
// are not there.
//
// "auto" reads the standard path when it exists and falls back to the defaults
// only when it does not. A file that exists but cannot be read is an error, not
// a fallback: quietly replaying on defaults is the mistake this guards against.
func resolveThresholds(flagValue string) (reconcile.Params, string, error) {
	path := flagValue
	explicit := true
	switch flagValue {
	case "":
		// An empty value is almost always an unset shell variable, not a
		// request for the defaults. Saying so beats replaying on the wrong
		// thresholds.
		return reconcile.Params{}, "", errors.New(`-config is empty; pass a config file path, "auto" or "none"`)
	case configNone:
		return reconcile.DefaultParams(), configNone, nil
	case configAuto:
		if _, err := os.Stat(standardConfigPath); errors.Is(err, os.ErrNotExist) {
			return reconcile.DefaultParams(), configNone, nil
		}
		path = standardConfigPath
		explicit = false
	}
	if _, err := os.ReadFile(path); err != nil {
		// Permission advice only helps when the file is there. A path the
		// operator typed that does not exist is a typo, not a permissions
		// problem.
		hint := "run as a user who can read it, or pass -config none for the built-in defaults"
		if explicit && errors.Is(err, os.ErrNotExist) {
			hint = "check the path, or pass -config none for the built-in defaults"
		}
		return reconcile.Params{}, "", fmt.Errorf("read config for reconcile thresholds: %w (%s)", err, hint)
	}
	cfg, err := config.Load(path)
	if err != nil {
		return reconcile.Params{}, "", err
	}
	p := reconcile.DefaultParams()
	if cfg.Reconcile.StaleAfter > 0 {
		p.StaleAfter = cfg.Reconcile.StaleAfter
	}
	if cfg.Reconcile.FreeAfter > 0 {
		p.FreeAfter = cfg.Reconcile.FreeAfter
	}
	if cfg.Reconcile.ConfidenceHalfLife > 0 {
		p.ConfidenceHalfLife = cfg.Reconcile.ConfidenceHalfLife
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return reconcile.Params{}, "", err
	}
	return p, abs, nil
}

// replayDatabase folds the log with this build's reconciler. The clock is
// pinned to the newest observation in the log, not the wall clock: confidence
// decays with age, so a replay against time.Now would change from one minute to
// the next and two builds run a second apart would disagree. The daemon
// reconciles every 30 seconds, so its stored entities were written at most a
// moment after that observation on a log that is still being fed.
func replayDatabase(ctx context.Context, st *sqlite.Store, params reconcile.Params) (diff.Replay, error) {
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
	params.Now = func() time.Time { return now }
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	snap, err := reconcile.New(st, quiet, params).Replay(ctx)
	if err != nil {
		return diff.Replay{}, err
	}
	return diff.Replay{
		Schema:       diff.ReplaySchemaVersion,
		Build:        fmt.Sprintf("%s (build %s)", version, buildNumber),
		Now:          now,
		Observations: count,
		Thresholds: diff.Thresholds{
			StaleAfterSeconds:         int64(params.StaleAfter / time.Second),
			FreeAfterSeconds:          int64(params.FreeAfter / time.Second),
			ConfidenceHalfLifeSeconds: int64(params.ConfidenceHalfLife / time.Second),
		},
		Hosts:           diff.FromSnapshot(snap),
		SharedDeviceIDs: snap.SharedDeviceIDs,
		Fields:          diff.ReplayFields,
	}, nil
}

// replayWith runs another tessera binary's `diff -replay` on the same input,
// with the same thresholds, and reads its result. The other binary does its own
// read-only copy, so the input is still never written. Builds older than this
// one have no machine-readable replay, so -against works only with builds that
// have `tessera diff`.
//
// The child gets a deadline and an output cap, and is asked to stop with an
// interrupt (so it can remove its own temporary copy) before it is killed.
func replayWith(ctx context.Context, bin, dbPath, configUsed string, timeout time.Duration) (diff.Replay, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out := &cappedBuffer{limit: maxReplayBytes, onOverflow: cancel}
	errb := &cappedBuffer{limit: 64 << 10}
	cmd := exec.CommandContext(ctx, bin, "diff", "-replay", "-db", dbPath, "-config", configUsed)
	cmd.Stdout, cmd.Stderr = out, errb
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	runErr := cmd.Run()
	switch {
	case out.overflow:
		return diff.Replay{}, fmt.Errorf("-against %s: printed more than %d bytes; that is not a replay", bin, maxReplayBytes)
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return diff.Replay{}, fmt.Errorf("-against %s: no result within %s (raise -against-timeout for a very large log)", bin, timeout)
	case ctx.Err() != nil:
		return diff.Replay{}, fmt.Errorf("-against %s: %w", bin, ctx.Err())
	case runErr != nil:
		return diff.Replay{}, fmt.Errorf("-against %s: %w: %s (the other binary must be a build with `tessera diff -replay`)",
			bin, runErr, strings.TrimSpace(errb.String()))
	}
	var r diff.Replay
	if err := json.Unmarshal(out.buf, &r); err != nil {
		return diff.Replay{}, fmt.Errorf("-against %s: unreadable replay output: %w", bin, err)
	}
	if r.Schema != diff.ReplaySchemaVersion {
		return diff.Replay{}, fmt.Errorf("-against %s: replay schema %d, this build reads %d", bin, r.Schema, diff.ReplaySchemaVersion)
	}
	return r, nil
}

// cappedBuffer keeps at most limit bytes and fails the write that would pass
// it, so a runaway child cannot grow this process without bound.
type cappedBuffer struct {
	buf        []byte
	limit      int64
	overflow   bool
	onOverflow func()
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if int64(len(c.buf)+len(p)) > c.limit {
		c.overflow = true
		if c.onOverflow != nil {
			c.onOverflow()
		}
		return 0, errors.New("output limit reached")
	}
	c.buf = append(c.buf, p...)
	return len(p), nil
}

func (c *cappedBuffer) String() string { return string(c.buf) }

// copyDatabase copies src (opened read-only) to dst. A -wal file beside src is
// copied too, so a database taken without a checkpoint still replays complete;
// SQLite folds it into the copy, never into the original.
//
// The main file and its -wal are two reads at two moments. If a writer
// checkpoints in between, the pair does not belong together and the copy is
// malformed. So both files are stat'ed before and after; if either moved, the
// copy is thrown away and taken again, a bounded number of times.
func copyDatabase(ctx context.Context, src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", src)
	}
	for attempt := 1; attempt <= copyAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		before := fileStamps(src)
		_ = os.Remove(dst)
		_ = os.Remove(dst + "-wal")
		if err := copyFile(src, dst); err != nil {
			return err
		}
		if before[1].exists {
			if err := copyFile(src+"-wal", dst+"-wal"); err != nil {
				return err
			}
		}
		if copyHook != nil {
			copyHook(attempt)
		}
		if fileStamps(src) == before {
			return nil
		}
		time.Sleep(time.Duration(attempt) * 100 * time.Millisecond)
	}
	return fmt.Errorf("%s kept changing while it was copied (%d attempts); take a copy with sqlite3 \".backup\" and diff that",
		src, copyAttempts)
}

type stamp struct {
	exists bool
	size   int64
	mtime  int64 // UnixNano: comparable with ==, unlike time.Time
}

func fileStamps(src string) [2]stamp {
	var out [2]stamp
	for i, p := range []string{src, src + "-wal"} {
		if fi, err := os.Stat(p); err == nil {
			out[i] = stamp{exists: true, size: fi.Size(), mtime: fi.ModTime().UnixNano()}
		}
	}
	return out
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
