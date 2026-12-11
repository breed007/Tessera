package reconcile

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/fixture"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// Synthetic device for the correction loop (2.0 E7): RFC 7042 MAC, RFC 5737
// address, invented hostname.
const (
	corrMAC  = "00:00:5e:00:53:71"
	corrIP   = "192.0.2.71"
	corrName = "porchcam-71"
)

// seedCorrected logs a device Tessera reads as a camera (its RTSP port), with
// a controller model and a DHCP hostname, then the operator's corrections.
func seedCorrected(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	sink := observation.NewSink("seed", st)
	rec := func(src observation.Source, sty observation.SubjectType, subj string, a observation.Attribute, v string, c int) {
		t.Helper()
		if _, err := sink.Record(ctx, src, sty, subj, a, v, c, observation.At(testT0)); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceActiveARP, observation.SubjectMAC, corrMAC, observation.AttrIPBinding, corrIP, 96)
	rec(observation.SourceActiveTCP, observation.SubjectIPv4, corrIP, observation.AttrOpenPort, "tcp/554", 85)
	rec(observation.SourcePassiveDHCP, observation.SubjectMAC, corrMAC, observation.AttrHostname, corrName, 80)
	rec(observation.SourceUniFi, observation.SubjectMAC, corrMAC, observation.AttrModel, "Widget 4K", 85)

	rec(observation.SourceManual, observation.SubjectMAC, corrMAC, observation.AttrDeviceClass, "printer", 100)
	rec(observation.SourceManual, observation.SubjectMAC, corrMAC, observation.AttrModel, "Gadget 2", 100)
	rec(observation.SourceManual, observation.SubjectMAC, corrMAC, observation.AttrHostname, "garage-printer", 100)
	// Filling a gap corrects nothing: no OS was concluded.
	rec(observation.SourceManual, observation.SubjectMAC, corrMAC, observation.AttrOSGuess, "Linux", 100)
}

func displacedBy(snap entity.Snapshot) map[string]entity.Displaced {
	out := map[string]entity.Displaced{}
	for _, d := range snap.Displaced {
		out[d.Attribute] = d
	}
	return out
}

// The E7 verify: an override records the verdict it displaced, from the
// inference layer and from a collector alike, and the record survives a
// rebuild because it is derived from the log.
func TestOverrideRecordsDisplacedVerdict(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	seedCorrected(t, st)
	recon := New(st, nil, testParams())

	var first []entity.Displaced
	for i := 0; i < 2; i++ {
		if _, err := recon.Rebuild(ctx); err != nil {
			t.Fatal(err)
		}
		snap, err := st.LoadEntities(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Hosts) != 1 || snap.Hosts[0].DeviceClass != "printer" || snap.Hosts[0].Model != "Gadget 2" {
			t.Fatalf("hosts = %+v, want the operator's values shown", snap.Hosts)
		}
		got := displacedBy(snap)
		if len(got) != 3 {
			t.Fatalf("displaced = %+v, want device_class, model and hostname", snap.Displaced)
		}
		if d := got["device_class"]; d.Value != "camera" || d.Source != "inferred" || d.Manual != "printer" ||
			strings.Join(d.Rules, ",") != "port:rtsp" || d.Confidence == 0 || !d.ManualAt.Equal(testT0) {
			t.Errorf("device_class displaced = %+v, want camera by port:rtsp", d)
		}
		if d := got["model"]; d.Value != "Widget 4K" || d.Source != "unifi" || d.Manual != "Gadget 2" || len(d.Rules) != 0 {
			t.Errorf("model displaced = %+v, want the controller's Widget 4K", d)
		}
		if d := got["hostname"]; d.Value != corrName || d.Source != "passive_dhcp" || d.StableID != "mac:"+corrMAC {
			t.Errorf("hostname displaced = %+v, want the DHCP hostname", d)
		}
		if i == 0 {
			first = snap.Displaced
		} else if a, b := mustMarshal(t, first), mustMarshal(t, snap.Displaced); a != b {
			t.Errorf("rebuild changed the displaced verdicts:\n%s\n%s", a, b)
		}
	}
}

// An operator who agrees with Tessera, up to case, has displaced nothing.
func TestAgreeingOverrideDisplacesNothing(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	sink := observation.NewSink("seed", st)
	for _, o := range []struct {
		src observation.Source
		v   string
	}{{observation.SourceUniFi, "Widget 4K"}, {observation.SourceManual, "widget 4k "}} {
		if _, err := sink.Record(ctx, o.src, observation.SubjectMAC, corrMAC, observation.AttrModel, o.v, 90, observation.At(testT0)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := New(st, nil, testParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	snap, _ := st.LoadEntities(ctx)
	if len(snap.Displaced) != 0 {
		t.Errorf("displaced = %+v, want none", snap.Displaced)
	}
}

// The E7 verify: a report round-trips through the fixture replay. The
// fixture carries no manual observation, so replayed it reproduces what
// Tessera concluded, while its expect block holds the operator's answer.
func TestCorrectionReportReplays(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	seedCorrected(t, st)
	if _, err := New(st, nil, testParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	snap, _ := st.LoadEntities(ctx)
	h := snap.Hosts[0]
	obs, err := st.ForSubjects(ctx, append(snap.SubjectsForHost(h.ID), h.StableID))
	if err != nil {
		t.Fatal(err)
	}
	var cs []fixture.Correction
	for _, d := range snap.Displaced {
		cs = append(cs, fixture.Correction{Attribute: d.Attribute, Operator: d.Manual, Tessera: d.Value,
			Source: d.Source, Confidence: d.Confidence, Rules: d.Rules})
	}
	rep := fixture.NewReport(fixture.ReportInput{StableID: h.StableID, Observations: obs, Corrections: cs, Version: "test"})

	// Through a file, as a contributor would hand it in.
	path := t.TempDir() + "/" + rep.Name + ".json"
	if err := fixture.Save(path, rep.Fixture); err != nil {
		t.Fatal(err)
	}
	f, err := fixture.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	hosts, _ := replayFixture(t, f)
	want := f.Expect.Hosts[0]
	got, ok := hosts[want["stable_id"]]
	if !ok {
		t.Fatalf("replay has no host %q (have %v)", want["stable_id"], hostIDs(hosts))
	}
	if got.DeviceClass != "camera" || got.Model != "Widget 4K" {
		t.Errorf("replayed host = %q / %q, want Tessera's own camera / Widget 4K", got.DeviceClass, got.Model)
	}
	if want["device_class"] != "printer" || want["model"] != "Gadget 2" {
		t.Errorf("expect = %v, want the operator's values", want)
	}
	blob := strings.ToLower(mustMarshal(t, rep))
	for _, bad := range []string{"53:71", corrIP, "porchcam", "garage"} {
		if strings.Contains(blob, bad) {
			t.Errorf("report leaks %q", bad)
		}
	}
}

// One source reporting both the operator's value and another at the same
// strength, as an mDNS sweep can, has not contradicted the operator. The
// verdict is not counted as displaced whichever of the two arrived last,
// so the row does not come and go from sweep to sweep. A source that has
// moved on from the operator's value, days later, has contradicted it.
func TestSplitVerdictDisplacesNothing(t *testing.T) {
	for _, tc := range []struct {
		name          string
		linux, droid  time.Duration // when each value was reported
		wantDisplaced bool
	}{
		{"operator's value last", 100 * time.Millisecond, 200 * time.Millisecond, false},
		{"other value last", 200 * time.Millisecond, 100 * time.Millisecond, false},
		{"operator's value days older", 48 * time.Hour, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newStore(t)
			ctx := context.Background()
			sink := observation.NewSink("seed", st)
			rec := func(src observation.Source, v string, at time.Time) {
				t.Helper()
				if _, err := sink.Record(ctx, src, observation.SubjectMAC, corrMAC, observation.AttrOSGuess, v, 80, observation.At(at)); err != nil {
					t.Fatal(err)
				}
			}
			rec(observation.SourceActiveMDNS, "Linux", testT0.Add(tc.linux))
			rec(observation.SourceActiveMDNS, "Android", testT0.Add(tc.droid))
			rec(observation.SourceManual, "Android", testT0)
			now := testT0.Add(49 * time.Hour)
			if _, err := New(st, nil, Params{Now: func() time.Time { return now }}).Rebuild(ctx); err != nil {
				t.Fatal(err)
			}
			snap, _ := st.LoadEntities(ctx)
			if got := len(snap.Displaced) == 1; got != tc.wantDisplaced {
				t.Errorf("displaced = %+v, want displaced %v", snap.Displaced, tc.wantDisplaced)
			}
		})
	}
}

// A merged device's report carries the merge, so it replays as the one
// host the operator corrected rather than as two.
func TestMergedCorrectionReportReplaysAsOneHost(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	sink := observation.NewSink("seed", st)
	const loneIP = "192.0.2.72"
	for _, o := range []struct {
		sty  observation.SubjectType
		subj string
		attr observation.Attribute
		v    string
		src  observation.Source
	}{
		{observation.SubjectIPv4, loneIP, observation.AttrOpenPort, "tcp/554", observation.SourceActiveTCP},
		{observation.SubjectMAC, corrMAC, observation.AttrHostname, corrName, observation.SourcePassiveDHCP},
		{observation.SubjectMAC, corrMAC, observation.AttrDeviceClass, "printer", observation.SourceManual},
	} {
		if _, err := sink.Record(ctx, o.src, o.sty, o.subj, o.attr, o.v, 85, observation.At(testT0)); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetMerge(ctx, entity.HostMerge{Secondary: "ip:" + loneIP, Primary: "mac:" + corrMAC, CreatedAt: testT0}); err != nil {
		t.Fatal(err)
	}
	if _, err := New(st, nil, testParams()).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	snap, _ := st.LoadEntities(ctx)
	if len(snap.Hosts) != 1 || len(snap.Displaced) != 1 || snap.Displaced[0].Value != "camera" {
		t.Fatalf("hosts %d, displaced %+v: want one merged host, camera displaced", len(snap.Hosts), snap.Displaced)
	}
	h := snap.Hosts[0]
	obs, err := st.ForSubjects(ctx, append(snap.SubjectsForHost(h.ID), h.StableID, loneIP))
	if err != nil {
		t.Fatal(err)
	}
	d := snap.Displaced[0]
	rep := fixture.NewReport(fixture.ReportInput{
		StableID: h.StableID, Observations: obs, Version: "test",
		Merges:      []fixture.Merge{{Secondary: "ip:" + loneIP, Primary: "mac:" + corrMAC}},
		Corrections: []fixture.Correction{{Attribute: d.Attribute, Operator: d.Manual, Tessera: d.Value, Source: d.Source, Rules: d.Rules}},
	})
	hosts, _ := replayFixture(t, rep.Fixture)
	got, ok := hosts[rep.Fixture.Expect.Hosts[0]["stable_id"]]
	if len(hosts) != 1 || !ok || got.DeviceClass != "camera" {
		t.Errorf("replay = %d hosts (%v), want the one merged host classed camera", len(hosts), hostIDs(hosts))
	}
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
