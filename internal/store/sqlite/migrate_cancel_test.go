package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A migration run cut short by a shutdown leaves the database at the last
// migration that finished: each one is a transaction, so the next start
// applies the rest without tripping over half an earlier one (2.1.3 QA).
func TestMigrateCanceledPartWayIsConsistent(t *testing.T) {
	full := func() int {
		st, err := Open(filepath.Join(t.TempDir(), "full.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if err := st.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		n, _ := st.AppliedMigrations(context.Background())
		return n
	}()
	interrupted := 0
	for i, delay := range []time.Duration{0, time.Millisecond, 3 * time.Millisecond, 10 * time.Millisecond, 30 * time.Millisecond} {
		path := filepath.Join(t.TempDir(), "t.db")
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(delay, cancel)
		err = st.Migrate(ctx)
		cancel()
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				t.Logf("attempt %d: %v (not context.Canceled)", i, err)
			}
			interrupted++
		}
		_ = st.Close()

		st, err = Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Migrate(context.Background()); err != nil {
			t.Errorf("attempt %d: migrating again after the interruption: %v", i, err)
		}
		if n, _ := st.AppliedMigrations(context.Background()); n != full {
			t.Errorf("attempt %d: %d migrations applied, want %d", i, n, full)
		}
		_ = st.Close()
	}
	t.Logf("%d of 5 runs interrupted", interrupted)
}

// Every connection gets busy_timeout from the DSN before any other
// statement; a DSN that sets its own keeps it.
func TestBusyTimeoutFromDSN(t *testing.T) {
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		dsn  string
		want int
	}{
		"plain path":        {filepath.Join(dir, "a.db"), 5000},
		"plain path, query": {filepath.Join(dir, "b.db") + "?_pragma=foreign_keys(1)", 5000},
		"file: URI":         {"file:" + filepath.Join(dir, "c.db"), 5000},
		"file: URI, mode":   {"file:" + filepath.Join(dir, "d.db") + "?mode=rwc", 5000},
		"user busy_timeout": {filepath.Join(dir, "e.db") + "?_pragma=busy_timeout(1234)", 1234},
		"user, other case":  {"file:" + filepath.Join(dir, "f.db") + "?_pragma=BUSY_TIMEOUT%282500%29", 2500},
	} {
		st, err := Open(tc.dsn)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		var got int
		if err := st.db.QueryRow("PRAGMA busy_timeout").Scan(&got); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got != tc.want {
			t.Errorf("%s: busy_timeout = %d, want %d", name, got, tc.want)
		}
		_ = st.Close()
	}
	if got := withPragmas("x.db?_pragma=busy_timeout(10)"); strings.Count(got, "busy_timeout") != 1 {
		t.Errorf("busy_timeout set twice: %q", got)
	}
}

// foreign_keys, synchronous and busy_timeout hold on every connection,
// including one database/sql opens to replace a connection the driver
// discarded, and a DSN cannot turn foreign keys off (Open always forced
// them on).
func TestPragmasOnReplacementConnections(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "p.db") + "?_pragma=foreign_keys(0)&_pragma=synchronous(FULL)"
	st, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	check := func(when string) {
		var fk, sync, bt int
		_ = st.db.QueryRow("PRAGMA foreign_keys").Scan(&fk)
		_ = st.db.QueryRow("PRAGMA synchronous").Scan(&sync)
		_ = st.db.QueryRow("PRAGMA busy_timeout").Scan(&bt)
		if fk != 1 || sync != 1 || bt != 5000 {
			t.Errorf("%s: foreign_keys=%d synchronous=%d busy_timeout=%d, want 1, 1 (NORMAL), 5000", when, fk, sync, bt)
		}
	}
	check("first connection")
	// With no idle connections kept, every statement runs on a connection
	// opened for it, as one opened to replace a discarded connection is.
	st.db.SetMaxIdleConns(0)
	check("new connections")
}
