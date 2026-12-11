package reconcile

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/fixture"
	"github.com/breed007/Tessera/internal/observation"
)

// The identification regression corpus.
//
// Every fixture in testdata/fixtures is replayed through the REAL write path and
// the REAL reconciler — an observation.Sink and reconcile.Rebuild, exactly what a
// live collector and the daemon use. Nothing here is a special case the engine
// knows about, which is what makes a passing fixture mean something.
//
// This is how a detection for hardware nobody here owns stays tested. A
// contributor captures the evidence once (`tessera fixture capture`); from then
// on any change that breaks their device fails in CI, on a machine that has
// never seen it.

const fixtureDir = "testdata/fixtures"

func TestIdentificationCorpus(t *testing.T) {
	fixtures, err := fixture.LoadDir(fixtureDir)
	if err != nil {
		t.Fatalf("load corpus: %v", err)
	}
	if len(fixtures) == 0 {
		t.Fatalf("no fixtures in %s — the corpus is the regression net; it must not be empty", fixtureDir)
	}

	for _, f := range fixtures {
		t.Run(f.Name, func(t *testing.T) {
			hosts, vendors := replayFixture(t, f)

			for _, want := range f.Expect.Hosts {
				id := want["stable_id"]
				if id == "" {
					t.Fatalf("expectation has no stable_id: %v", want)
				}
				got, ok := hosts[id]
				if !ok {
					t.Errorf("no host %q in the folded result (have %v)", id, hostIDs(hosts))
					continue
				}
				for field, wantVal := range want {
					if field == "stable_id" {
						continue
					}
					gotVal, err := hostField(got, field)
					if field == "vendor" {
						// A vendor belongs to an interface; the host shows the first.
						gotVal, err = vendors[got.ID], nil
					}
					if err != nil {
						t.Errorf("%s: %v", id, err)
						continue
					}
					if gotVal != wantVal {
						t.Errorf("%s.%s = %q, want %q", id, field, gotVal, wantVal)
					}
				}
			}
		})
	}
}

// Fixtures must arrive redacted. A reviewer accepting a contributed fixture
// should not have to take that on trust, and a lapse is permanent once merged.
func TestCorpusIsRedacted(t *testing.T) {
	fixtures, err := fixture.LoadDir(fixtureDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fixtures {
		if !f.Redacted && !f.Synthetic {
			t.Errorf("fixture %q is neither redacted nor synthetic — a fixture in the "+
				"public corpus must be one or the other; see CONTRIBUTING.md", f.Name)
		}
	}
}

// replayFixture writes the fixture's observations through the ordinary sink and
// folds them, returning the resulting hosts by stable id.
//
// The clock is pinned just after the fixture's own timeline. Confidence decays
// with age (§3.3), so replaying against wall-clock "now" would decay a fixture
// toward zero and make the corpus fail on the calendar rather than on a change.
func replayFixture(t *testing.T, f *fixture.Fixture) (map[string]entity.Host, map[int64]string) {
	t.Helper()
	st := newStore(t)
	ctx := context.Background()

	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	sink := observation.NewSink("fixture", st)
	for _, o := range f.Replay(t0) {
		if _, err := sink.Record(ctx, o.Source, o.SubjectType, o.Subject,
			o.Attribute, o.Value, o.Confidence, observation.At(o.ObservedAt)); err != nil {
			t.Fatalf("record %s/%s: %v", o.Subject, o.Attribute, err)
		}
	}
	for _, m := range f.Merges {
		if err := st.SetMerge(ctx, entity.HostMerge{Secondary: m.Secondary, Primary: m.Primary, CreatedAt: t0}); err != nil {
			t.Fatalf("merge %s: %v", m.Secondary, err)
		}
	}

	last := t0
	for _, o := range f.Observations {
		if e := t0.Add(o.Offset()); e.After(last) {
			last = e
		}
	}
	recon := New(st, nil, Params{Now: func() time.Time { return last.Add(time.Minute) }})
	if _, err := recon.Rebuild(ctx); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	snap, err := st.LoadEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]entity.Host, len(snap.Hosts))
	for _, h := range snap.Hosts {
		out[h.StableID] = h
	}
	// The vendor a host shows: its first interface, in MAC order, that has one.
	vendors := map[int64]string{}
	for _, i := range snap.Interfaces {
		if vendors[i.HostID] == "" {
			vendors[i.HostID] = i.OUIVendor
		}
	}
	return out, vendors
}

// hostField maps a fixture's field name to the entity value. Adding a field here
// is what makes it assertable in a fixture.
func hostField(h entity.Host, field string) (string, error) {
	switch field {
	case "display_name":
		return h.DisplayName, nil
	case "device_class":
		return h.DeviceClass, nil
	case "os_guess":
		return h.OSGuess, nil
	case "os_version":
		return h.OSVersion, nil
	case "model":
		return h.Model, nil
	case "firmware":
		return h.Firmware, nil
	case "hostname":
		// The reconciler folds a hostname into the display name.
		return h.DisplayName, nil
	case "confidence":
		return fmt.Sprint(h.Confidence), nil
	case "device_class_by":
		return h.DeviceClassBy, nil
	case "os_guess_by":
		return h.OSGuessBy, nil
	case "device_class_rules":
		return strings.Join(h.DeviceClassRules, ","), nil
	case "os_guess_rules":
		return strings.Join(h.OSGuessRules, ","), nil
	}
	return "", fmt.Errorf("fixture asserts unknown field %q (add it to hostField)", field)
}

func hostIDs(hosts map[string]entity.Host) []string {
	out := make([]string, 0, len(hosts))
	for id := range hosts {
		out = append(out, id)
	}
	return out
}
