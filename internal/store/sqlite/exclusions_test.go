package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"testing/fstest"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/store"
)

// lastMigration112 is the newest migration Tessera 1.1.2 shipped.
const lastMigration112 = 20

// db112 builds a database with the 1.1.2 schema: the shipped migrations only.
func db112(t *testing.T, path string) *sql.DB {
	t.Helper()
	all, err := filepath.Glob("migrations/*.up.sql")
	if err != nil || len(all) <= lastMigration112 {
		t.Fatalf("migrations: %v (%d)", err, len(all))
	}
	sort.Strings(all)
	old := fstest.MapFS{}
	for _, p := range all[:lastMigration112] {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		old[filepath.Base(p)] = &fstest.MapFile{Data: b}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RunMigrations(context.Background(), db, fs.FS(old)); err != nil {
		t.Fatal(err)
	}
	return db
}

// An upgraded 1.1.2 database's ignored hosts arrive as no-alert exclusions,
// and stay out of review after the 2.0 reconciler rebuilds the entity layer
// (which no longer reads the 1.x flag).
func TestUpgradeMigratesIgnoredToNoAlert(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "v112.db")
	db := db112(t, path)
	const (
		macIgnored = "00:00:5e:00:53:01"
		macKept    = "00:00:5e:00:53:02"
		ipIgnored  = "192.0.2.30"
		stamp      = "2026-10-01T12:00:00.000Z"
	)
	// The 1.x state: the log carries the manual flag, the hosts table the
	// reconciled result an operator saw.
	for _, o := range [][4]string{
		{"mac", macIgnored, "ip_binding", "192.0.2.10"},
		{"mac", macKept, "ip_binding", "192.0.2.20"},
		{"ipv4", ipIgnored, "liveness", "up"},
	} {
		if _, err := db.Exec(`INSERT INTO observations (observed_at, source, collector_id, subject_type, subject, attribute, value, confidence)
			VALUES (?, 'passive_arp', 'seed', ?, ?, ?, ?, 90)`, stamp, o[0], o[1], o[2], o[3]); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range [][2]string{{"mac", macIgnored}, {"ipv4", ipIgnored}} {
		if _, err := db.Exec(`INSERT INTO observations (observed_at, source, collector_id, subject_type, subject, attribute, value, confidence)
			VALUES (?, 'manual', 'api', ?, ?, 'ignored', 'true', 100)`, stamp, s[0], s[1]); err != nil {
			t.Fatal(err)
		}
	}
	for i, h := range []struct {
		stable  string
		ignored int
	}{{"mac:" + macIgnored, 1}, {"mac:" + macKept, 0}, {"ip:" + ipIgnored, 1}} {
		if _, err := db.Exec(`INSERT INTO hosts (id, stable_id, ignored, confidence, first_seen, last_seen) VALUES (?, ?, ?, 0, ?, ?)`,
			i+1, h.stable, h.ignored, stamp, stamp); err != nil {
			t.Fatal(err)
		}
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
	rows, err := st.ListExclusions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]entity.Exclusion{}
	for _, e := range rows {
		got[e.Target] = e
	}
	if len(rows) != 2 {
		t.Fatalf("migrated %d exclusions, want 2: %+v", len(rows), rows)
	}
	for target, kind := range map[string]entity.TargetKind{macIgnored: entity.TargetMAC, ipIgnored: entity.TargetIP} {
		e, ok := got[target]
		if !ok || e.Kind != kind || e.Reach != entity.ReachNoAlert || e.Origin != entity.OriginOperator || !e.InEffect(time.Now()) {
			t.Errorf("%s: %+v", target, e)
		}
	}

	// After a 2.0 rebuild, the hosts are still out of review.
	if _, err := reconcile.New(st, nil, reconcile.DefaultParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	reg := exclusion.New(st, nil)
	if err := reg.Load(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := st.LoadEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reg.Apply(&snap)
	seen := 0
	for _, h := range snap.Hosts {
		want := h.StableID != "mac:"+macKept
		if h.Ignored != want {
			t.Errorf("%s: ignored = %v, want %v", h.StableID, h.Ignored, want)
		}
		seen++
	}
	if seen != 3 {
		t.Errorf("rebuild produced %d hosts, want 3", seen)
	}
}

func TestExclusionStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	exp := now.Add(24 * time.Hour)
	id, err := st.AddExclusion(ctx, entity.Exclusion{Target: "decoy.example", Kind: entity.TargetFQDN, Reach: entity.ReachNoProbe,
		Reason: "lab decoy", Origin: entity.OriginOperator, CreatedAt: now, CreatedBy: "op", ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetExclusionResolved(ctx, id, []string{"192.0.2.11", "192.0.2.12"}, now); err != nil {
		t.Fatal(err)
	}
	e, err := st.GetExclusion(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if e.Target != "decoy.example" || e.Reason != "lab decoy" || !e.ExpiresAt.Equal(exp) || len(e.Resolved) != 2 || e.ResolvedAt == nil || e.ApprovedAt != nil {
		t.Errorf("round trip: %+v", e)
	}

	sid, _ := st.AddExclusion(ctx, entity.Exclusion{Target: "192.0.2.5", Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginSuggested, CreatedAt: now})
	if err := st.ApproveExclusion(ctx, id, "op", now); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("approving an operator exclusion: %v, want ErrNotFound", err)
	}
	if err := st.ApproveExclusion(ctx, sid, "op", now); err != nil {
		t.Fatal(err)
	}
	if err := st.ApproveExclusion(ctx, sid, "op", now); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("approving twice: %v, want ErrNotFound", err)
	}
	if err := st.DeleteExclusion(ctx, id); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteExclusion(ctx, id); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second delete: %v, want ErrNotFound", err)
	}
}

// An API token's expiry that does not parse reads as expired, never as none.
func TestTokenExpiryUnreadableIsExpired(t *testing.T) {
	if tokenExpiry("") != nil {
		t.Error(`"" should mean no expiry`)
	}
	got := tokenExpiry("not a time")
	if got == nil || got.After(time.Now()) {
		t.Errorf("unreadable expiry → %v, want a time in the past", got)
	}
}
