package sqlite

import (
	"context"
	"errors"
	"path/filepath"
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

		// The interrupted statement can hold SQLite's lock for a moment
		// after Close in this process; a real restart is a new process,
		// which the lock does not outlive. Wait it out here.
		for deadline := time.Now().Add(5 * time.Second); ; {
			if st, err = Open(path); err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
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
