package reconcile

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/diff"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// seedDiffNetwork writes a small invented network (RFC 5737 addresses, RFC 7042
// documentation MACs) whose classifications come from distinct inference rules,
// so a change to one rule has a known blast radius. It returns the newest
// observation time, which is what `tessera diff` pins the clock to.
func seedDiffNetwork(t *testing.T, st store.Store) time.Time {
	t.Helper()
	ctx := context.Background()
	sink := observation.NewSink("seed", st)
	t0 := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	at := t0
	rec := func(src observation.Source, typ observation.SubjectType, subj string, attr observation.Attribute, val string, conf int) {
		t.Helper()
		at = at.Add(time.Second)
		if _, err := sink.Record(ctx, src, typ, subj, attr, val, conf, observation.At(at)); err != nil {
			t.Fatalf("record %s %s: %v", subj, attr, err)
		}
	}
	hosts := []struct {
		mac, ip string
		ports   []string
	}{
		{"00:00:5e:00:53:01", "192.0.2.1", []string{"tcp/32400"}},           // media server: port:plex
		{"00:00:5e:00:53:02", "192.0.2.2", []string{"tcp/9100"}},            // printer: port:printing
		{"00:00:5e:00:53:03", "192.0.2.3", []string{"tcp/22"}},              // computer: port:ssh
		{"00:00:5e:00:53:04", "192.0.2.4", []string{"tcp/32400", "tcp/22"}}, // plex plus ssh: server outvotes computer
		{"00:00:5e:00:53:05", "192.0.2.5", []string{"tcp/32400"}},           // plex, but named by hand below
	}
	for _, h := range hosts {
		rec(observation.SourcePassiveARP, observation.SubjectMAC, h.mac, observation.AttrIPBinding, h.ip, 90)
		for _, p := range h.ports {
			rec(observation.SourceActiveTCP, observation.SubjectIPv4, h.ip, observation.AttrOpenPort, p, 90)
		}
	}
	rec(observation.SourceManual, observation.SubjectMAC, "00:00:5e:00:53:05", observation.AttrDeviceClass, "server", 100)
	return at
}

func pinned(now time.Time) Params { return Params{Now: func() time.Time { return now }} }

// A rule change is reported on exactly the hosts the rule decides, and on no
// host where it voted but lost or where a manual annotation overrides it.
func TestPlantedRuleChangeReportsExactlyItsHosts(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	now := seedDiffNetwork(t, st)
	if _, err := New(st, nil, pinned(now)).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	stored, err := st.LoadEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Plant: port:plex now votes for a media device instead of a server.
	orig := infer
	t.Cleanup(func() { infer = orig })
	infer = func(in inferInput) inferResult {
		res := orig(in)
		for _, r := range res.deviceRules {
			if r == "port:plex" && res.deviceClass == "server" {
				res.deviceClass = "media / TV device"
			}
		}
		return res
	}
	replayed, err := New(st, nil, pinned(now)).Replay(ctx)
	if err != nil {
		t.Fatal(err)
	}

	rep := diff.Compare(diff.FromSnapshot(stored), diff.FromSnapshot(replayed), diff.Options{})
	var keys []string
	for _, c := range rep.Changed {
		keys = append(keys, c.Key)
		if len(c.Changes) != 1 || c.Changes[0].Field != diff.FieldDeviceClass {
			t.Errorf("%s: changes %+v, want only device_class", c.Key, c.Changes)
		}
	}
	want := []string{"mac:00:00:5e:00:53:01", "mac:00:00:5e:00:53:04"}
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("changed hosts = %v, want %v", keys, want)
	}
	if n := len(rep.Rekeyed) + len(rep.Appeared) + len(rep.Disappeared); n != 0 {
		t.Errorf("unexpected re-keyed/appeared/disappeared: %+v", rep)
	}
}

// A database diffed against the build that wrote it is empty, and a replay is
// the same every time: no wall clock, no map order.
func TestReplayMatchesRebuildAndIsDeterministic(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	now := seedDiffNetwork(t, st)
	if _, err := New(st, nil, pinned(now)).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	stored, err := st.LoadEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep := diff.Compare(diff.FromSnapshot(stored), diff.FromSnapshot(stored), diff.Options{}); !rep.Empty() {
		t.Fatalf("self-compare not empty: %+v", rep)
	}
	first, err := New(st, nil, pinned(now)).Replay(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep := diff.Compare(diff.FromSnapshot(stored), diff.FromSnapshot(first), diff.Options{}); !rep.Empty() {
		t.Fatalf("replay differs from the rebuild that wrote the database: %+v", rep)
	}
	for i := 0; i < 10; i++ {
		again, err := New(st, nil, pinned(now)).Replay(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(first, again) {
			t.Fatalf("replay %d differs from the first", i+2)
		}
	}
}
