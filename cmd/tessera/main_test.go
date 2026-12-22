package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// captureStderr runs fn with os.Stderr redirected, and returns what it wrote.
// The CLI's logger and the flag package both write to os.Stderr at call time.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	defer func() { os.Stderr = orig }()
	fn()
	w.Close()
	return <-done
}

// -h prints usage and succeeds, for every subcommand. Through 1.1.2 each one
// returned flag.ErrHelp and the process exited 1.
func TestHelpExitsZero(t *testing.T) {
	for _, cmd := range []string{"run", "migrate", "demo", "fixture", "export", "setup", "diff"} {
		var err error
		out := captureStderr(t, func() { err = run([]string{cmd, "-h"}) })
		if err != nil {
			t.Errorf("tessera %s -h returned %v, want nil", cmd, err)
		}
		if !strings.Contains(out, "Usage") {
			t.Errorf("tessera %s -h printed no usage: %q", cmd, out)
		}
	}
}

// migrate applies the schema and nothing else. It used to build the whole
// daemon, so on an install with no accounts it announced FIRST-RUN SETUP (and,
// with a setup token required, minted one) for a UI that was not running.
func TestMigratePrintsNoFirstRunBanner(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "tessera.db")
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := "storage:\n  driver: sqlite\n  dsn: " + db + "\napi:\n  require_setup_token: true\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	out := captureStderr(t, func() { err = run([]string{"migrate", "-config", cfgPath}) })
	if err != nil {
		t.Fatalf("migrate: %v\n%s", err, out)
	}
	if strings.Contains(out, "FIRST-RUN") {
		t.Errorf("migrate printed the first-run banner:\n%s", out)
	}
	if !strings.Contains(out, "migrations applied") {
		t.Errorf("migrate did not report success:\n%s", out)
	}
	if _, err := os.Stat(db); err != nil {
		t.Errorf("database not created: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), "setup") || e.Name() == "secret.key" {
			t.Errorf("migrate wrote %s; it should touch only the database", e.Name())
		}
	}
}

// A restart in place hands signals back before it decides, and a shutdown
// signal that arrived first always wins: whether the watcher has acted on it
// yet or it is still buffered. Through the 2.0 betas one arriving after the
// check and before the exec was lost.
func TestShutdownWinsTheRestartRace(t *testing.T) {
	noNotify := func(chan<- os.Signal, ...os.Signal) {}
	stopped := 0
	countStop := func(chan<- os.Signal) { stopped++ }

	quiet := watchShutdownSignals(context.Background(), noNotify, countStop)
	if quiet.handoff() {
		t.Error("handoff reported a signal that never came")
	}
	if quiet.ctx.Err() != nil {
		t.Error("handoff with no signal canceled the shutdown context")
	}
	if stopped != 1 {
		t.Errorf("signal.Stop called %d times, want 1", stopped)
	}
	_ = quiet.handoff()
	if stopped != 1 {
		t.Error("a second handoff stopped the signals again")
	}

	// A signal sent just before the handoff, with no time for the watcher to
	// run, must still win every time.
	for i := 0; i < 2000; i++ {
		s := watchShutdownSignals(context.Background(), noNotify, func(chan<- os.Signal) {})
		s.ch <- syscall.SIGTERM
		if !s.handoff() {
			t.Fatalf("attempt %d: a SIGTERM before the handoff lost to the restart", i)
		}
	}
}

// run and migrate write a database and listen; with no config file they
// would fall back to /var/lib/tessera and every interface. Both refuse, and
// say which path they expected.
func TestRunAndMigrateRequireAConfigFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.yaml")
	for _, cmd := range []string{"run", "migrate"} {
		err := run([]string{cmd})
		if err == nil || !strings.Contains(err.Error(), "-config is required") || !strings.Contains(err.Error(), "/etc/tessera/config.yaml") {
			t.Errorf("tessera %s with no -config: %v", cmd, err)
		}
		err = run([]string{cmd, "-config", missing})
		if err == nil || !strings.Contains(err.Error(), missing) || !strings.Contains(err.Error(), "does not exist") {
			t.Errorf("tessera %s -config <missing>: %v", cmd, err)
		}
		err = run([]string{cmd, "-config", "configs/absent-demo.yaml"})
		if err == nil || !strings.Contains(err.Error(), "working directory") {
			t.Errorf("tessera %s with a missing relative path does not name the working directory: %v", cmd, err)
		}
		err = run([]string{cmd, "-config", t.TempDir()})
		if err == nil || !strings.Contains(err.Error(), "is a directory") {
			t.Errorf("tessera %s -config <dir>: %v", cmd, err)
		}
	}
	// No command at all is run, and asks for the file the same way.
	if err := run(nil); err == nil || !strings.Contains(err.Error(), "-config is required") {
		t.Errorf("tessera with no arguments: %v", err)
	}
}

// An empty or missing -data is refused by name, before anything is created;
// it used to fail with "mkdir : no such file or directory".
func TestDemoRejectsAnEmptyDataDirectory(t *testing.T) {
	for _, args := range [][]string{{"demo", "-data", ""}, {"demo", "-data=  "}, {"demo", "-data"}} {
		err := run(args)
		if err == nil || !strings.Contains(err.Error(), "-data") || strings.Contains(err.Error(), "mkdir") {
			t.Errorf("%q: %v", args, err)
		}
	}
}
