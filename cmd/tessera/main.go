// Command tessera is the discovery-first IPAM daemon (see the build spec).
//
// Subcommands:
//
//	tessera run     -config path     run the daemon (default)
//	tessera migrate -config path     apply schema migrations and exit
//	tessera demo    [-config path] [-full] [-data dir]  seed an invented network into its own data directory, print entities
//	tessera fixture -subject <mac|ip|id>    capture a redacted regression fixture
//	tessera diff    -db <copy> [-json] [-against <binary>]  replay a log and compare (exit 0 same, 1 differ, 2 error)
//	tessera version                  print version and exit
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/breed007/Tessera/internal/app"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/release"
	"github.com/breed007/Tessera/internal/restorestatus"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// version (marketing) and buildNumber (YYYY.MM.DD.HH.mm build stamp) are set at
// build time via -ldflags. version is PINNED (2.1.3) and bumped by hand at real
// releases — NOT per commit; buildNumber increments every build. Both are for
// display: a Docker or test build may set version to anything. What gates
// database compatibility is release.Version, compiled in.
var (
	version     = release.Version
	buildNumber = "dev"
)

func main() {
	// A build flag that sets an empty version (a Docker build with no
	// VERSION) shows the release instead of nothing.
	if strings.TrimSpace(version) == "" {
		version = release.Version
	}
	err := run(os.Args[1:])
	if err == nil {
		return
	}
	code, msg := exitFor(err)
	if msg != "" {
		fmt.Fprintln(os.Stderr, "tessera: "+msg)
	}
	os.Exit(code)
}

// exitFor is the exit status for an error run returned, and the message to
// print ("" for none).
func exitFor(err error) (int, string) {
	// A subcommand with its own exit statuses (diff: 1 means "differences",
	// not "failed") says so; everything else is a failure, status 1.
	var st exitStatus
	if errors.As(err, &st) {
		if st.err != nil {
			return st.code, st.err.Error()
		}
		return st.code, ""
	}
	// The port or the data directory is held, the directory cannot be
	// locked, or the configuration is refused: a distinct status, which the
	// systemd unit does not restart on, since restarting cannot fix any of
	// them.
	if errors.Is(err, app.ErrInUse) || errors.Is(err, app.ErrNoLock) || errors.Is(err, app.ErrConfig) {
		return app.ExitInUse, err.Error()
	}
	return 1, err.Error()
}

// run dispatches a subcommand. A help request (-h, -help) is not an error:
// the flag package has already printed the usage, and exiting 1 after doing
// what was asked breaks scripts that probe for a flag.
func run(args []string) error {
	err := dispatch(args)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func dispatch(args []string) error {
	cmd := "run"
	if len(args) > 0 && !isFlag(args[0]) {
		cmd, args = args[0], args[1:]
	}

	switch cmd {
	case "version":
		fmt.Printf("tessera %s (build %s)\n", version, buildNumber)
		return nil
	case "run":
		return cmdRun(args)
	case "migrate":
		return cmdMigrate(args)
	case "fixture":
		return cmdFixture(args)
	case "demo":
		return cmdDemo(args)
	case "export":
		return cmdExport(args)
	case "setup":
		return cmdSetup(args)
	case "diff":
		return cmdDiff(args)
	case "user":
		return cmdUser(args)
	default:
		return fmt.Errorf("unknown command %q (run|setup|migrate|user|demo|fixture|export|diff|version)", cmd)
	}
}

func isFlag(s string) bool { return len(s) > 0 && s[0] == '-' }

// newLogger builds the structured logger. Secrets are never passed to it; the
// config secret fields are not part of any logged value.
func newLogger(level slog.Level) *slog.Logger {
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
}

// packagedConfigPath is where the packages install the config file; the
// systemd unit and the container image pass it to run explicitly.
const packagedConfigPath = "/etc/tessera/config.yaml"

// loadConfig parses the shared flags and loads the config file. With
// required set (run and migrate, the commands that write a database and
// listen), -config must name a file that exists: falling back to the
// built-in defaults would open /var/lib/tessera and listen on every
// interface, which is never what a mistyped path meant. The other commands
// keep the defaults for a missing file.
func loadConfig(args []string, name string, required bool) (config.Config, *slog.Logger, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	def, usage := "configs/tessera.example.yaml", "path to config file"
	if required {
		def, usage = "", "path to config file (required; packaged installs use "+packagedConfigPath+")"
	}
	path := fs.String("config", def, usage)
	debug := fs.Bool("debug", false, "verbose logging")
	if err := fs.Parse(args); err != nil {
		return config.Config{}, nil, err
	}
	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := newLogger(level)
	if required {
		if err := requireConfigFile(name, *path); err != nil {
			return config.Config{}, log, err
		}
	}
	// A config path that is a directory is refused for every command, as
	// requireConfigFile refuses it for the ones that need a config.
	if fi, err := os.Stat(*path); *path != "" && err == nil && fi.IsDir() {
		return config.Config{}, log, app.Refused(fmt.Errorf("%s: config file %s is a directory; pass -config with the path to the config file", name, *path))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		// A file that cannot be read may be on a mount not ready yet, so it
		// stays a plain failure and the service manager tries again. One that
		// reads but does not parse or validate is a config refusal (exit 78)
		// for every command: no retry fixes its content.
		var pe *iofs.PathError
		if errors.As(err, &pe) {
			return config.Config{}, log, err
		}
		return config.Config{}, log, app.Refused(err)
	}
	return cfg, log, nil
}

// requireConfigFile reports a missing -config, or one naming no file, with
// the path it expected and where a relative path was looked for.
func requireConfigFile(cmd, path string) error {
	if path == "" {
		return fmt.Errorf("%s: -config is required: name the config file (packaged installs: -config %s)", cmd, packagedConfigPath)
	}
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		where := ""
		if !filepath.IsAbs(path) {
			if wd, werr := os.Getwd(); werr == nil {
				where = fmt.Sprintf(" (a relative path is read from the working directory, %s)", wd)
			}
		}
		return fmt.Errorf("%s: config file %s does not exist%s; pass -config with the path to the config file (packaged installs: %s)",
			cmd, path, where, packagedConfigPath)
	case err != nil:
		return fmt.Errorf("%s: config file: %w", cmd, err)
	case fi.IsDir():
		// A refusal (exit 78): no retry turns a directory into a file.
		return app.Refused(fmt.Errorf("%s: config file %s is a directory; pass -config with the path to the config file", cmd, path))
	}
	return nil
}

// cmdRun starts the daemon and blocks until SIGINT/SIGTERM, then shuts down
// cleanly (§M0 graceful shutdown).
func cmdRun(args []string) error {
	cfg, log, err := loadConfig(args, "run", true)
	if err != nil {
		return err
	}

	sigs := watchShutdownSignals(context.Background(), signal.Notify, signal.Stop)
	defer sigs.handoff()
	// A manual cancel layer for the API's "restart to apply settings": it
	// stops the daemon cleanly, then restartInPlace starts it again.
	ctx, cancel := context.WithCancel(sigs.ctx)
	defer cancel()
	var restart atomic.Bool

	app.Version, app.Build = version, buildNumber
	a, err := app.NewDaemon(ctx, cfg, log)
	if err != nil {
		return stoppedDuringStart(sigs.ctx, err, log)
	}
	defer a.Close()
	a.SetRestart(func() { restart.Store(true); cancel() })

	if err := a.Run(ctx); err != nil {
		return err
	}
	if restart.Load() {
		// Release the database and the data directory lock before the new
		// image takes them; Run has already closed the listener.
		_ = a.Close()
		if !sigs.handoff() {
			return restartInPlace(log)
		}
	}
	log.Info("tessera stopped cleanly")
	return nil
}

// stoppedDuringStart is the result of a start that failed: nil, a clean
// stop, when a shutdown signal canceled it (a migration or the key file's
// second look cut short; each migration is a transaction, so the database
// is left at the last one that finished), otherwise the failure.
func stoppedDuringStart(sigCtx context.Context, err error, log *slog.Logger) error {
	if sigCtx.Err() != nil && errors.Is(err, context.Canceled) {
		log.Info("tessera stopped during startup", "reason", err)
		return nil
	}
	return err
}

// shutdownSignals turns SIGINT and SIGTERM into a canceled context, and at a
// restart in place decides between the restart and a shutdown asked for at
// the same moment: shutdown wins. signal.NotifyContext cannot decide that,
// since its stop cancels the context too, and a signal it has received but
// not yet acted on is lost.
type shutdownSignals struct {
	ctx      context.Context
	ch       chan os.Signal
	stop     func(chan<- os.Signal)
	quit     chan struct{}
	done     chan struct{}
	got      atomic.Bool
	once     sync.Once
	signaled bool
}

// watchShutdownSignals starts watching; notify and stop are signal.Notify
// and signal.Stop outside tests.
func watchShutdownSignals(parent context.Context, notify func(chan<- os.Signal, ...os.Signal), stop func(chan<- os.Signal)) *shutdownSignals {
	ctx, cancel := context.WithCancel(parent)
	s := &shutdownSignals{ctx: ctx, ch: make(chan os.Signal, 1), stop: stop, quit: make(chan struct{}), done: make(chan struct{})}
	notify(s.ch, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		defer close(s.done)
		select {
		case <-s.ch:
			s.got.Store(true)
			cancel()
		case <-s.quit:
		}
	}()
	return s
}

// handoff hands SIGINT and SIGTERM back to their default action and reports
// whether one arrived before that. Once it returns, a signal ends the process,
// here or in the image a restart in place execs, instead of being caught by a
// handler the exec discards; one that arrived earlier was either acted on
// (got) or is still buffered in ch. Later calls return the first answer.
func (s *shutdownSignals) handoff() bool {
	s.once.Do(func() {
		s.stop(s.ch)
		close(s.quit)
		<-s.done
		s.signaled = s.got.Load() || len(s.ch) > 0
	})
	return s.signaled
}

// restartInPlace replaces this process with a fresh run of the same binary,
// with the same arguments and environment, keeping the process id. The
// service manager sees one long-running service, so restarts made from the
// UI never count toward its start limit, which is kept for real crash loops.
// It returns only if the exec fails; Tessera then exits cleanly and the
// service manager starts it again, as it did before.
func restartInPlace(log *slog.Logger) error {
	exe, err := os.Executable()
	if err == nil {
		log.Info("restarting in place")
		err = syscall.Exec(exe, os.Args, os.Environ())
	}
	log.Error("restart in place failed; exiting so the service manager starts Tessera again", "err", err)
	return nil
}

// cmdMigrate applies migrations and exits.
func cmdMigrate(args []string) error {
	cfg, log, err := loadConfig(args, "migrate", true)
	if err != nil {
		return err
	}
	r, err := app.Migrate(context.Background(), cfg, log)
	if err != nil {
		return err
	}
	printPreUpgradeBackup(os.Stdout, r)
	printOrphanRepair(os.Stdout, r.Repair)
	return nil
}

// printPreUpgradeBackup names the copy taken before the migrations, when
// there were any to apply.
func printPreUpgradeBackup(w io.Writer, r app.MigrateResult) {
	switch {
	case r.NewDatabase:
		fmt.Fprintln(w, "new database; nothing to back up")
		return
	case r.Backup == "":
		fmt.Fprintln(w, "nothing to migrate; no backup taken")
		return
	}
	fmt.Fprintf(w, "backup before upgrading: %s in the data directory (%s)\n", r.Backup, restorestatus.Size(r.BackupSize))
}

// printOrphanRepair tells the operator what the 0034 migration repaired,
// in counts only. It prints nothing when 0034 was already applied.
func printOrphanRepair(w io.Writer, r sqlite.OrphanRepair) {
	if !r.Ran {
		return
	}
	if r.Total() == 0 && r.LeftTotal() == 0 {
		fmt.Fprintln(w, "orphaned rows: none found")
		return
	}
	fmt.Fprintf(w, "orphaned rows repaired: %d (%s)\n", r.Total(), r.Summary())
	if n := r.LeftTotal(); n > 0 {
		fmt.Fprintf(w, "orphaned rows left in place: %d\n", n)
	}
}
