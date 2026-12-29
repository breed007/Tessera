package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/app"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// Start-up refusals that a restart cannot fix exit with the status the
// systemd unit does not restart on (RestartPreventExitStatus=78); other
// failures exit 1, and a subcommand's own status is kept.
func TestExitFor(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		code int
	}{
		"config refusal":  {fmt.Errorf("start: %w", app.Refused(errors.New("storage.dsn refused"))), 78},
		"in use":          {fmt.Errorf("start: %w", app.ErrInUse), 78},
		"no lock":         {app.ErrNoLock, 78},
		"other failure":   {errors.New("api server failed"), 1},
		"subcommand code": {exitStatus{code: 2, err: errors.New("x")}, 2},
	} {
		if code, msg := exitFor(tc.err); code != tc.code || msg == "" {
			t.Errorf("%s: exitFor = %d, %q; want %d with a message", name, code, msg, tc.code)
		}
	}
	if app.ExitInUse != 78 {
		t.Errorf("ExitInUse = %d, want 78 to match deploy/tessera.service", app.ExitInUse)
	}
}

// run, migrate and reset-2fa agree on the status for each config problem:
// 1 for a file that is missing (it may be on a mount not ready yet), 78 for
// content no retry can fix (2.1.3 QA).
func TestConfigExitStatusAgreesAcrossCommands(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.yaml")
	broken := filepath.Join(dir, "broken.yaml")
	if err := os.WriteFile(broken, []byte("storage: [unclosed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badDSN := writeConfig(t, t.TempDir(), "file:frag.db#x")
	commands := map[string]func(cfg string) []string{
		"run":     func(cfg string) []string { return []string{"run", "-config", cfg} },
		"migrate": func(cfg string) []string { return []string{"migrate", "-config", cfg} },
		"reset-2fa": func(cfg string) []string {
			return []string{"user", "reset-2fa", "-config", cfg, "-user", "synthetic-admin"}
		},
	}
	for cmd, args := range commands {
		for name, tc := range map[string]struct {
			cfg  string
			code int
		}{
			"missing config":  {missing, 1},
			"config is a dir": {dir, 78},
			"broken config":   {broken, 78},
			"refused DSN":     {badDSN, 78},
		} {
			var err error
			_ = captureStderr(t, func() { err = run(args(tc.cfg)) })
			if err == nil {
				t.Errorf("%s, %s: succeeded", cmd, name)
				continue
			}
			if code, _ := exitFor(err); code != tc.code {
				t.Errorf("%s, %s: exit %d, want %d (%v)", cmd, name, code, tc.code, err)
			}
		}
	}
}

// A -config that is a directory is refused (78) by every command that
// reads a config, including the ones where the config is optional.
func TestConfigDirectoryRefusedEverywhere(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(t.TempDir())
	for name, args := range map[string][]string{
		"fixture": {"fixture", "-config", dir, "-subject", "00:00:5e:00:53:01"},
		"demo":    {"demo", "-config", dir, "-data", filepath.Join(t.TempDir(), "demo")},
	} {
		var err error
		_ = captureStderr(t, func() { err = run(args) })
		if code, _ := exitFor(err); err == nil || code != 78 {
			t.Errorf("%s: exit %d (%v), want 78", name, code, err)
		}
	}
}

// A shutdown signal that cancels the start (during migrations, say) is a
// clean stop, exit 0; the same error without a signal is still a failure.
func TestStoppedDuringStartIsClean(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	canceled := fmt.Errorf("app: migrate: store: apply migration 0007: %w", context.Canceled)
	sig, stop := context.WithCancel(context.Background())
	stop()
	if err := stoppedDuringStart(sig, canceled, log); err != nil {
		t.Errorf("signaled start = %v, want a clean stop", err)
	}
	if err := stoppedDuringStart(context.Background(), canceled, log); err == nil {
		t.Error("a cancellation without a signal was treated as a clean stop")
	}
	other := errors.New("app: migrate: disk I/O error")
	if err := stoppedDuringStart(sig, other, log); err == nil {
		t.Error("a real failure during a signal was hidden")
	}
}

// tessera migrate prints what 0034 repaired, in counts, and nothing once
// 0034 has been applied.
func TestPrintOrphanRepair(t *testing.T) {
	var b strings.Builder
	printOrphanRepair(&b, sqlite.OrphanRepair{})
	if b.String() != "" {
		t.Errorf("printed %q for a migrate that did not run 0034", b.String())
	}
	b.Reset()
	printOrphanRepair(&b, sqlite.OrphanRepair{Ran: true})
	if b.String() != "orphaned rows: none found\n" {
		t.Errorf("clean database: %q", b.String())
	}
	b.Reset()
	printOrphanRepair(&b, sqlite.OrphanRepair{Ran: true, Deleted: map[string]int{"recovery_codes": 2}, Cleared: map[string]int{"addresses": 1}})
	if want := "orphaned rows repaired: 3 (recovery_codes deleted 2, addresses cleared 1)\n"; b.String() != want {
		t.Errorf("got %q, want %q", b.String(), want)
	}
}

func TestPrintPreUpgradeBackup(t *testing.T) {
	var b strings.Builder
	printPreUpgradeBackup(&b, app.MigrateResult{Backup: "backups/tessera-pre-0033-20261229T010203Z.db", BackupSize: 3 << 20})
	if got := b.String(); got != "backup before upgrading: backups/tessera-pre-0033-20261229T010203Z.db in the data directory (3.0 MB)\n" {
		t.Errorf("got %q", got)
	}
	b.Reset()
	printPreUpgradeBackup(&b, app.MigrateResult{})
	if got := b.String(); got != "nothing to migrate; no backup taken\n" {
		t.Errorf("got %q", got)
	}
	b.Reset()
	printPreUpgradeBackup(&b, app.MigrateResult{NewDatabase: true})
	if got := b.String(); got != "new database; nothing to back up\n" {
		t.Errorf("got %q", got)
	}
}
