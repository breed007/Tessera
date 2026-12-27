package exclusion

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/store"
)

// The write half of memStore, for the controller sync.
func (m *memStore) AddExclusion(_ context.Context, e entity.Exclusion) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var id int64
	for _, r := range m.rows {
		id = max(id, r.ID)
	}
	e.ID = id + 1
	m.rows = append(m.rows, e)
	return e.ID, nil
}

func (m *memStore) DeleteExclusion(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, r := range m.rows {
		if r.ID == id {
			m.rows = append(m.rows[:i], m.rows[i+1:]...)
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) Audit(context.Context, string, string, string) error { return nil }

func hp(s string) ControllerTarget {
	return ControllerTarget{Addr: netip.MustParseAddr(s), Reason: "honeypot"}
}

func TestControllerSyncAddsAndRemovesOnlyItsOwn(t *testing.T) {
	ctx := context.Background()
	st := &memStore{rows: []entity.Exclusion{
		// An operator's exclusion on the same address, and another
		// controller's, are never touched by this one's sync.
		{ID: 1, Kind: entity.TargetIP, Target: "192.0.2.50", Reach: entity.ReachNoProbe, Origin: entity.OriginOperator},
		{ID: 2, Kind: entity.TargetIP, Target: "192.0.2.60", Reach: entity.ReachNoProbe, Origin: entity.OriginController, CreatedBy: "controller:other"},
	}}
	reg := New(st, nil)
	if err := reg.Load(ctx); err != nil {
		t.Fatal(err)
	}

	if err := reg.SyncController(ctx, st, "unifi", []ControllerTarget{hp("192.0.2.50"), hp("198.51.100.7")}); err != nil {
		t.Fatal(err)
	}
	if !reg.Blocked(netip.MustParseAddr("198.51.100.7")) {
		t.Fatal("a declared honeypot is not blocked after the sync")
	}
	var mine []entity.Exclusion
	for _, r := range st.rows {
		if r.CreatedBy == "controller:unifi" {
			mine = append(mine, r)
		}
	}
	if len(mine) != 2 {
		t.Fatalf("want 2 controller exclusions, got %d: %+v", len(mine), mine)
	}
	for _, r := range mine {
		if r.Origin != entity.OriginController || r.Reach != entity.ReachNoProbe || r.Kind != entity.TargetIP || r.Reason == "" {
			t.Errorf("controller exclusion has the wrong shape: %+v", r)
		}
	}

	// Same list again: nothing changes.
	before := len(st.rows)
	if err := reg.SyncController(ctx, st, "unifi", []ControllerTarget{hp("192.0.2.50"), hp("198.51.100.7")}); err != nil {
		t.Fatal(err)
	}
	if len(st.rows) != before {
		t.Errorf("an unchanged list rewrote exclusions: %d rows, want %d", len(st.rows), before)
	}

	// The controller drops one: only that exclusion goes.
	if err := reg.SyncController(ctx, st, "unifi", []ControllerTarget{hp("192.0.2.50")}); err != nil {
		t.Fatal(err)
	}
	if reg.Blocked(netip.MustParseAddr("198.51.100.7")) {
		t.Error("an address the controller no longer declares is still blocked")
	}
	for _, id := range []int64{1, 2} {
		found := false
		for _, r := range st.rows {
			found = found || r.ID == id
		}
		if !found {
			t.Errorf("exclusion #%d belongs to someone else and was removed", id)
		}
	}
}

// A restart with the controller down: the stored controller exclusions apply
// from the first Load, before any poll, because they live in the database.
func TestControllerExclusionsSurviveARestart(t *testing.T) {
	ctx := context.Background()
	st := &memStore{}
	if err := New(st, nil).SyncController(ctx, st, "unifi", []ControllerTarget{hp("203.0.113.9")}); err != nil {
		t.Fatal(err)
	}
	restarted := New(st, nil)
	if err := restarted.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if !restarted.Blocked(netip.MustParseAddr("203.0.113.9")) {
		t.Error("a controller exclusion did not survive a restart")
	}
}

func TestControllerSyncReportsAStoreFailure(t *testing.T) {
	st := &memStore{listErr: errors.New("disk")}
	if err := New(st, nil).SyncController(context.Background(), st, "unifi", []ControllerTarget{hp("203.0.113.9")}); err == nil {
		t.Error("a failed read was reported as a successful sync")
	}
}

// A zoned honeypot address keeps no zone in its exclusion, so the exclusion
// names the address Tessera sees; one stored with a zone by 2.0.0 still
// blocks and is replaced by the plain form on the next sync.
func TestControllerTargetDropsTheZone(t *testing.T) {
	ctx := context.Background()
	st := &memStore{rows: []entity.Exclusion{
		{ID: 1, Kind: entity.TargetIP, Target: "fe80::5%eth0", Reach: entity.ReachNoProbe, Origin: entity.OriginController, CreatedBy: "controller:unifi"},
	}}
	reg := New(st, nil)
	if err := reg.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if !reg.Blocked(netip.MustParseAddr("fe80::5")) {
		t.Error("a stored zoned target does not block its address")
	}
	if err := reg.SyncController(ctx, st, "unifi", []ControllerTarget{hp("fe80::5%eth0")}); err != nil {
		t.Fatal(err)
	}
	if len(st.rows) != 1 || st.rows[0].Target != "fe80::5" {
		t.Fatalf("want one exclusion on fe80::5, got %+v", st.rows)
	}
	if !reg.Blocked(netip.MustParseAddr("fe80::5")) {
		t.Error("the plain target does not block its address")
	}
}
