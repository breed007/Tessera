package reconcile

import (
	"context"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// Naming rules (2.0 E5) as the reconciler applies them. The per-rule fixtures
// in testdata/fixtures cover the plain cases; these cover what a fixture
// cannot express: precedence settings, conflicts, and the log itself.

const namingMAC = "00:00:5e:00:53:a1"

func recordModel(t *testing.T, st store.Store, src observation.Source, v string, conf int) {
	t.Helper()
	sink := observation.NewSink("seed", st)
	if _, err := sink.Record(context.Background(), src, observation.SubjectMAC, namingMAC,
		observation.AttrModel, v, conf, observation.At(testT0)); err != nil {
		t.Fatal(err)
	}
}

func rebuildSnap(t *testing.T, st store.Store) entity.Snapshot {
	t.Helper()
	ctx := context.Background()
	if _, err := New(st, nil, testParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := st.LoadEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// A source-precedence setting picks the ranked value; the guard still keeps
// a more specific one, "whatever the sources' ranks".
func TestSpecificityGuardOverridesPrecedence(t *testing.T) {
	st := newStore(t)
	if err := st.SetPrecedence(context.Background(), entity.SourcePrecedence{Attribute: "model", Source: "unifi"}); err != nil {
		t.Fatal(err)
	}
	recordModel(t, st, observation.SourceUniFi, "Widget 4K", 90)
	recordModel(t, st, observation.SourceActiveMDNS, "Widget 4K (3rd generation)", 40)
	snap := rebuildSnap(t, st)
	if got := snap.Hosts[0].Model; got != "Widget 4K (3rd generation)" {
		t.Errorf("model = %q, want the more specific value", got)
	}
}

// modelConflicts returns the model conflicts in a snapshot as "A | B".
func modelConflicts(snap entity.Snapshot) []string {
	var out []string
	for _, c := range snap.Conflicts {
		if c.Attribute == "model" {
			out = append(out, c.ValueA+" | "+c.ValueB)
		}
	}
	return out
}

// When the guard overrides the ranked winner, a conflict says so: the value
// shown against the value the ranking chose. An operator can then see the
// override and correct it.
func TestSpecificityOverrideOpensConflict(t *testing.T) {
	st := newStore(t)
	recordModel(t, st, observation.SourceUniFi, "Widget 4K", 90)
	recordModel(t, st, observation.SourceActiveMDNS, "Widget 4K (3rd generation)", 60)
	snap := rebuildSnap(t, st)
	got := modelConflicts(snap)
	if len(got) != 1 || got[0] != "Widget 4K (3rd generation) | Widget 4K" {
		t.Errorf("model conflicts = %q, want the shown value against the ranked one", got)
	}
}

// When the more specific value wins on rank, a vaguer form agrees with it and
// opens no conflict; a genuinely different model still does, stated against
// the value shown.
func TestSpecificityGuardConflicts(t *testing.T) {
	st := newStore(t)
	recordModel(t, st, observation.SourceActiveMDNS, "Widget 4K (3rd generation)", 90)
	recordModel(t, st, observation.SourceUniFi, "Widget 4K", 60)
	if got := modelConflicts(rebuildSnap(t, st)); len(got) != 0 {
		t.Fatalf("conflict between a model and its less specific form: %q", got)
	}

	recordModel(t, st, observation.SourceFingerbank, "Widget HD", 70)
	got := modelConflicts(rebuildSnap(t, st))
	if len(got) != 1 || got[0] != "Widget 4K (3rd generation) | Widget HD" {
		t.Errorf("model conflicts = %q, want the shown model against the different one", got)
	}
}

// A weak, old, longer report must not hold the model against fresh ones. The
// log keeps a value's first row forever, so without a floor on the guard's
// candidates this value would win for the life of the database.
func TestStaleLongerModelDoesNotLockIn(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	sink := observation.NewSink("seed", st)
	rec := func(src observation.Source, v string, conf int, at time.Time) {
		if _, err := sink.Record(ctx, src, observation.SubjectMAC, namingMAC,
			observation.AttrModel, v, conf, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceFingerbank, "Widget X Pro Max", 20, testT0.Add(-300*24*time.Hour))
	for i := range 5 {
		rec(observation.SourceActiveMDNS, "Widget X", 90, testT0.Add(-time.Duration(i)*time.Minute))
	}
	snap := rebuildSnap(t, st)
	if got := snap.Hosts[0].Model; got != "Widget X" {
		t.Errorf("model = %q, want the fresh value: a stale longer one must not lock in", got)
	}
	if got := modelConflicts(snap); len(got) != 0 {
		t.Errorf("model conflicts = %q, want none: the stale value is below the conflict floor", got)
	}
}

// An operator who shortens a model has corrected it; the guard does not
// overrule them.
func TestManualModelIsNotGuarded(t *testing.T) {
	st := newStore(t)
	recordModel(t, st, observation.SourceActiveMDNS, "Widget 4K (3rd generation)", 88)
	recordModel(t, st, observation.SourceManual, "Widget", 100)
	snap := rebuildSnap(t, st)
	if got := snap.Hosts[0].Model; got != "Widget" {
		t.Errorf("model = %q, want the manual value", got)
	}
}

// A component name from a collector is dropped; the same text typed by an
// operator is believed.
func TestManualComponentModelIsKept(t *testing.T) {
	st := newStore(t)
	recordModel(t, st, observation.SourceManual, "Espressif ESP32", 100)
	snap := rebuildSnap(t, st)
	if got := snap.Hosts[0].Model; got != "Espressif ESP32" {
		t.Errorf("model = %q, want the manual value", got)
	}
}

// Display normalization works on the in-memory copy. The log keeps what the
// collector reported, and inference, which matches registry names, still
// sees the full name.
func TestNamingLeavesEvidenceUntouched(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	sink := observation.NewSink("seed", st)
	if _, err := sink.Record(ctx, observation.SourceUniFi, observation.SubjectMAC, namingMAC,
		observation.AttrOUIVendor, "Intel Corporation", 80, observation.At(testT0)); err != nil {
		t.Fatal(err)
	}
	recordModel(t, st, observation.SourceUniFi, "Espressif ESP32", 75)
	snap := rebuildSnap(t, st)

	if got := snap.Interfaces[0].OUIVendor; got != "Intel" {
		t.Errorf("vendor = %q, want the name without its legal form", got)
	}
	if h := snap.Hosts[0]; h.Model != "" {
		t.Errorf("model = %q, want empty: a component is not the device", h.Model)
	}
	// "intel corp" is what the pc-maker rule matches; it must still fire.
	if rules := snap.Hosts[0].DeviceClassRules; len(rules) == 0 || rules[0] != "vendor:pc-maker" {
		t.Errorf("device_class_rules = %v, want the vendor rule to see the registry name", rules)
	}

	obs, err := st.RecentObservations(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"Intel Corporation": false, "Espressif ESP32": false}
	for _, o := range obs {
		if _, ok := want[o.Value]; ok {
			want[o.Value] = true
		}
	}
	for v, seen := range want {
		if !seen {
			t.Errorf("observation %q is not in the log as reported", v)
		}
	}
}
