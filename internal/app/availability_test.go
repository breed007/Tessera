package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/health"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// An unreachable source holds the availability row of a device only it saw;
// a device something healthy also saw goes offline as usual. When the hold
// reaches its bound, the held device's row is stamped when it was last seen,
// not when the hold ended (2.0 E6).
func TestAvailabilityHoldsAnUnreachableSourcesDevices(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	now := t0
	tr := health.New(st, health.Params{}, nil)
	tr.SetClock(func() time.Time { return now })
	tr.Watch("stubctl")
	for range 12 {
		now = now.Add(5 * time.Minute)
		tr.Record(ctx, "stubctl", 20)
	}
	lastSeen := now
	for _, o := range []struct{ collector, mac, ip string }{
		{"stubctl", "02:00:00:00:e6:01", "198.51.100.1"},
		{"stubctl", "02:00:00:00:e6:02", "198.51.100.2"},
		{"passive", "02:00:00:00:e6:02", "198.51.100.2"},
	} {
		if _, err := observation.NewSink(o.collector, st).Record(ctx, observation.SourceUniFi, observation.SubjectMAC, o.mac,
			observation.AttrIPBinding, o.ip, 90, observation.At(lastSeen)); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(5 * time.Minute)
	tr.Fail(ctx, "stubctl", errors.New("connection refused"))

	id1, id2 := int64(1), int64(2)
	snap := entity.Snapshot{
		Hosts: []entity.Host{
			{ID: id1, StableID: "mac:02:00:00:00:e6:01", LastSeen: lastSeen},
			{ID: id2, StableID: "mac:02:00:00:00:e6:02", LastSeen: lastSeen},
		},
		Interfaces: []entity.Interface{{HostID: id1, MAC: "02:00:00:00:e6:01"}, {HostID: id2, MAC: "02:00:00:00:e6:02"}},
		Addresses: []entity.Address{
			{HostID: &id1, IP: "198.51.100.1", State: entity.StateStale},
			{HostID: &id2, IP: "198.51.100.2", State: entity.StateStale},
		},
	}
	last := map[string]bool{"mac:02:00:00:00:e6:01": true, "mac:02:00:00:00:e6:02": true}
	hold := func(h entity.Host) bool { return tr.Holds(ctx, st.CollectorsForSubjects, snap, h) }
	held := map[string]bool{}

	// A day and a half into the outage: only the device a healthy collector
	// also saw goes offline.
	now = lastSeen.Add(36 * time.Hour)
	evs := availabilityChanges(snap, last, now, hold, held)
	if len(evs) != 1 || evs[0].StableID != "mac:02:00:00:00:e6:02" || evs[0].Online || !evs[0].At.Equal(now) {
		t.Fatalf("during the outage: %+v, want only the device a healthy collector saw, offline now", evs)
	}
	if !held["mac:02:00:00:00:e6:01"] {
		t.Fatal("the held device was not remembered")
	}
	last["mac:02:00:00:00:e6:02"] = false

	// Past the bound, the outage still on: the held device goes offline,
	// stamped when it was last seen.
	now = lastSeen.Add(health.DefaultWindow + time.Hour)
	evs = availabilityChanges(snap, last, now, hold, held)
	if len(evs) != 1 || evs[0].StableID != "mac:02:00:00:00:e6:01" || evs[0].Online || !evs[0].At.Equal(lastSeen) {
		t.Fatalf("past the bound: %+v, want the held device offline at %v", evs, lastSeen)
	}
	if len(held) != 0 {
		t.Fatalf("held = %v after the release, want empty", held)
	}
}
