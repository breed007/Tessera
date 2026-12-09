package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/diff"
	"github.com/breed007/Tessera/internal/reconcile"
)

func rebuildWith(t *testing.T, s *seeder, halfLife time.Duration, now time.Time) {
	t.Helper()
	p := reconcile.Params{ConfidenceHalfLife: halfLife, Now: func() time.Time { return now }}
	if _, err := reconcile.New(s.st, nil, p).Rebuild(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// A runaway -against binary cannot grow this process without bound.
func TestDiffAgainstOutputCap(t *testing.T) {
	path, s := newDiffDB(t)
	s.closeDB()
	old := maxReplayBytes
	maxReplayBytes = 1000
	t.Cleanup(func() { maxReplayBytes = old })
	script := filepath.Join(t.TempDir(), "chatty-tessera")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nhead -c 200000 /dev/zero\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, err := runDiff(t, "-db", path, "-against", script)
	if code != diffError || err == nil || !strings.Contains(err.Error(), "more than 1000 bytes") {
		t.Fatalf("exit %d, err %v; want 2 naming the cap", code, err)
	}
}

// A write that lands while the input is being copied (a live WAL database)
// makes the copy start over, so the main file and the -wal always match.
func TestDiffRecopiesWhenInputChanges(t *testing.T) {
	path, s := newDiffDB(t) // writer stays open: WAL mode, rows in the -wal
	var attempts int
	copyHook = func(attempt int) {
		attempts = attempt
		if attempt == 1 {
			s.host(macNew, ipNew, "tcp/9100")
		}
	}
	t.Cleanup(func() { copyHook = nil })

	code, out, err := runDiff(t, "-db", path, "-json")
	if err != nil || code != diffDiffer {
		t.Fatalf("exit %d, err %v\n%s", code, err, out)
	}
	if attempts != 2 {
		t.Errorf("copied %d times, want 2", attempts)
	}
	var rep diff.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Appeared) != 1 || rep.Appeared[0].Key != "mac:"+macNew {
		t.Errorf("appeared = %+v, want the host written during the first copy", rep.Appeared)
	}
}

// An input that never holds still is an error, not a torn replay.
func TestDiffGivesUpOnInputThatKeepsChanging(t *testing.T) {
	path, s := newDiffDB(t)
	old := copyAttempts
	copyAttempts = 2
	n := 0
	copyHook = func(int) {
		n++
		s.rec("passive_arp", "mac", macNew, "ip_binding", ipNew, 90+n%5)
	}
	t.Cleanup(func() { copyHook, copyAttempts = nil, old })
	code, _, err := runDiff(t, "-db", path)
	if code != diffError || err == nil || !strings.Contains(err.Error(), "kept changing") {
		t.Fatalf("exit %d, err %v; want 2", code, err)
	}
}
