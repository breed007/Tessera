package sqlite

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// Every way an exclusion changes writes its event in the same transaction:
// added, approved and removed, with the target, origin and reach a reader
// filters on (2.0 U4).
func TestExclusionChangesAreRecorded(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	id, err := st.AddExclusion(ctx, entity.Exclusion{Target: "198.51.100.9", Kind: entity.TargetIP, Reach: entity.ReachNoProbe,
		Origin: entity.OriginSuggested, Reason: "answers on every port", CreatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ApproveExclusion(ctx, id, "bench", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteExclusion(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteExclusion(ctx, id); err == nil {
		t.Fatal("second delete succeeded")
	}
	evs, err := st.ListEvents(ctx, entity.EventFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{entity.EventExclusionRemoved, entity.EventExclusionApproved, entity.EventExclusionAdded}
	if len(evs) != len(want) {
		t.Fatalf("events %+v, want %v", evs, want)
	}
	for i, e := range evs {
		if e.Kind != want[i] || e.Target != "198.51.100.9" || e.Old != string(entity.OriginSuggested) || e.New != string(entity.ReachNoProbe) || e.RecordedAt.IsZero() {
			t.Errorf("event %d = %+v, want %s", i, e, want[i])
		}
	}
}

// Events written before 2.0 U4 were recorded when they happened, so the
// upgrade sets recorded_at from at.
func TestUpgradeRecordsOldEventsWhenTheyHappened(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	db := db112(t, path)
	const stamp = "2026-10-01T12:00:00.000Z"
	if _, err := db.Exec(`INSERT INTO events (at, kind, stable_id, message) VALUES (?, 'new_device', 'mac:00:00:5e:00:53:01', 'new')`, stamp); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	evs, err := st.ListEvents(ctx, entity.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || !evs[0].RecordedAt.Equal(evs[0].At) || evs[0].At.IsZero() {
		t.Fatalf("events %+v, want recorded_at = at", evs)
	}
}

// The last look never moves backward.
func TestChangesSeenNeverMovesBackward(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES (7, 'bench', 'x', 'viewer', '', '')`); err != nil {
		t.Fatal(err)
	}
	if _, _, found, err := st.ChangesSeen(ctx, 7); err != nil || found {
		t.Fatalf("fresh user found=%v err=%v", found, err)
	}
	now := time.Now()
	for _, id := range []int64{10, 4, 12} {
		if err := st.SetChangesSeen(ctx, 7, id, now); err != nil {
			t.Fatal(err)
		}
	}
	if id, _, _, _ := st.ChangesSeen(ctx, 7); id != 12 {
		t.Errorf("seen %d, want 12", id)
	}
}
