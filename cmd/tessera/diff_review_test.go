package main

// Tests for the QA findings on the first E1 pull request. Each one failed
// against the code before its fix.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

func execSQL(t *testing.T, path, q string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(q); err != nil {
		t.Fatal(err)
	}
}

// A database migrated by a newer build is refused, not replayed with an old
// reading of a new schema.
func TestDiffRefusesNewerSchema(t *testing.T) {
	path, s := newDiffDB(t)
	s.closeDB()
	execSQL(t, path, `INSERT INTO schema_migrations (version) VALUES ('0099_future')`)
	code, _, err := runDiff(t, "-db", path)
	if code != diffError || err == nil || !strings.Contains(err.Error(), "newer build") {
		t.Fatalf("exit %d, err %v; want 2, written by a newer build", code, err)
	}
}

// A SQLite file with an empty migrations table is not an empty Tessera install.
func TestDiffRefusesEmptyMigrationsTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bare.db")
	execSQL(t, path, `CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT)`)
	code, _, err := runDiff(t, "-db", path)
	if code != diffError || err == nil {
		t.Fatalf("exit %d, err %v; want 2", code, err)
	}
}

// fakeReplayBinary writes a script that prints this build's replay of path with
// edit applied, standing in for another build.
func fakeReplayBinary(t *testing.T, path string, edit func(map[string]any)) string {
	t.Helper()
	code, out, err := runDiff(t, "-db", path, "-replay")
	if err != nil || code != diffSame {
		t.Fatalf("replay: exit %d, err %v", code, err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "replay.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "other-tessera")
	body := "#!/bin/sh\ncat '" + filepath.Join(dir, "replay.json") + "'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return script
}

// The other build must have read the same log: a different observation count
// means it did not, and its hosts prove nothing.
func TestDiffAgainstRefusesDifferentLog(t *testing.T) {
	path, s := newDiffDB(t)
	s.closeDB()
	bin := fakeReplayBinary(t, path, func(d map[string]any) {
		d["observations"] = d["observations"].(float64) - 1
	})
	code, _, err := runDiff(t, "-db", path, "-against", bin)
	if code != diffError || err == nil || !strings.Contains(err.Error(), "same log") {
		t.Fatalf("exit %d, err %v; want 2 naming the log mismatch", code, err)
	}
}

// Two replays on different half-lives can pick different winners; comparing
// them would report changes no rule made.
func TestDiffAgainstRefusesDifferentThresholds(t *testing.T) {
	path, s := newDiffDB(t)
	s.closeDB()
	bin := fakeReplayBinary(t, path, func(d map[string]any) {
		d["thresholds"] = map[string]any{"stale_after_seconds": 86400, "free_after_seconds": 604800, "confidence_half_life_seconds": 1}
	})
	code, _, err := runDiff(t, "-db", path, "-against", bin)
	if code != diffError || err == nil || !strings.Contains(err.Error(), "thresholds") {
		t.Fatalf("exit %d, err %v; want 2 naming the thresholds", code, err)
	}
}

// The half-life decides contests. A database reconciled with a 720h half-life
// and replayed on the 72h default reports a device_class change no rule made;
// replayed with the instance's config it reports nothing, also -against.
func TestDiffUsesConfiguredThresholds(t *testing.T) {
	path, s := newDiffDB(t)
	mac := "00:00:5e:00:53:21"
	s.rec(observation.SourceActiveMDNS, observation.SubjectMAC, mac, observation.AttrDeviceClass, "NAS", 95)
	s.at = s.at.Add(10 * 24 * time.Hour)
	s.rec(observation.SourcePassiveDHCP, observation.SubjectMAC, mac, observation.AttrDeviceClass, "computer", 60)
	now := s.at
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("reconcile:\n  confidence_half_life: 720h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rebuildWith(t, s, 720*time.Hour, now)
	s.closeDB()

	code, out, err := runDiff(t, "-db", path, "-config", cfgPath)
	if err != nil || code != diffSame {
		t.Fatalf("with the instance config: exit %d, err %v\n%s", code, err, out)
	}
	if !strings.Contains(out, "half-life 720h") || !strings.Contains(out, cfgPath) {
		t.Errorf("header does not name the thresholds used:\n%s", out)
	}
	code, out, _ = runDiff(t, "-db", path, "-config", "none")
	if code != diffDiffer || !strings.Contains(out, `"NAS" (active_mdns) -> "computer" (passive_dhcp)`) {
		t.Errorf("on defaults: exit %d, want the half-life flip reported\n%s", code, out)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TESSERA_TEST_AS_CLI", "1")
	code, out, err = runDiff(t, "-db", path, "-config", cfgPath, "-against", self)
	if err != nil || code != diffSame {
		t.Fatalf("-against with the config: exit %d, err %v\n%s", code, err, out)
	}
}

// An interrupt stops the -against child and removes the temporary copy.
func TestDiffInterruptCleansUp(t *testing.T) {
	path, s := newDiffDB(t)
	s.closeDB()
	tmp := t.TempDir()
	pidFile := filepath.Join(tmp, "child.pid")
	script := filepath.Join(tmp, "slow-tessera")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho $$ > '"+pidFile+"'\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(tmp, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "diff", "-db", path, "-against", script)
	cmd.Env = append(os.Environ(), "TESSERA_TEST_AS_CLI=1", "TMPDIR="+work)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var child int
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(pidFile); err == nil && len(b) > 0 {
			child, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			break
		}
	}
	if child == 0 {
		_ = cmd.Process.Kill()
		t.Fatal("the -against child never started")
	}
	t.Cleanup(func() { _ = syscall.Kill(child, syscall.SIGKILL) })

	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != diffError {
			t.Errorf("exit = %v, want status 2", err)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("diff did not exit after an interrupt")
	}
	if err := syscall.Kill(child, 0); err == nil {
		t.Error("the -against child is still running")
	}
	left, _ := filepath.Glob(filepath.Join(work, "tessera-diff-*"))
	if len(left) > 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
}

// A hung -against binary is stopped at the deadline.
func TestDiffAgainstTimeout(t *testing.T) {
	path, s := newDiffDB(t)
	s.closeDB()
	script := filepath.Join(t.TempDir(), "hung-tessera")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	code, _, err := runDiff(t, "-db", path, "-against", script, "-against-timeout", "300ms")
	if code != diffError || err == nil || !strings.Contains(err.Error(), "no result within") {
		t.Fatalf("exit %d, err %v; want 2 naming the timeout", code, err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
}
