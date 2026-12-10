package decoy_test

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/decoy"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/fixture"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

const capturedFixture = "../reconcile/testdata/fixtures/decoy-gateway-honeypot.json"

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// fold writes observations through the ordinary sink, runs the real
// reconciler, and returns the entity snapshot and the moment just after the
// last observation.
func fold(t *testing.T, obs []observation.Observation) (entity.Snapshot, time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "decoy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	sink := observation.NewSink("fixture", st)
	last := t0
	for _, o := range obs {
		if _, err := sink.Record(ctx, o.Source, o.SubjectType, o.Subject, o.Attribute, o.Value, o.Confidence, observation.At(o.ObservedAt)); err != nil {
			t.Fatal(err)
		}
		if o.ObservedAt.After(last) {
			last = o.ObservedAt
		}
	}
	now := last.Add(time.Minute)
	if _, err := reconcile.New(st, nil, reconcile.Params{Now: func() time.Time { return now }}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := st.LoadEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return snap, now
}

// suspects folds obs and runs the heuristic as the app does: the snapshot,
// plus the silence evidence from the log.
func suspects(t *testing.T, obs []observation.Observation) []decoy.Suspicion {
	t.Helper()
	snap, now := fold(t, obs)
	return decoy.Suspects(snap, obs, now)
}

func captured(t *testing.T, keepController bool) []observation.Observation {
	t.Helper()
	f, err := fixture.Load(capturedFixture)
	if err != nil {
		t.Fatal(err)
	}
	var out []observation.Observation
	for _, o := range f.Replay(t0) {
		if o.Source == observation.SourceUniFi && !keepController {
			continue
		}
		out = append(out, o)
	}
	return out
}

// The captured honeypot, as a network with no controller would see it: only
// what the prober observed. It must yield a suggestion.
func TestCapturedDecoyIsSuspected(t *testing.T) {
	got := suspects(t, captured(t, false))
	if len(got) != 1 || got[0].Target != "10.10.0.1" {
		t.Fatalf("want one suspicion for the captured decoy, got %+v", got)
	}
	if got[0].Reason == "" {
		t.Error("a suggestion without a reason")
	}
}

// The same capture with the controller's declaration: the controller has
// already said what it is, and the heuristic has nothing to add.
func TestControllerIdentityIsNeverSecondGuessed(t *testing.T) {
	if got := suspects(t, captured(t, true)); len(got) != 0 {
		t.Fatalf("the heuristic fired on a controller-identified host: %+v", got)
	}
}

// synthetic builds a device's prober observations: open ports, the banners
// it sent, and the ports where the banner grab proved silence.
func synthetic(ip string, banners map[int]string, silent []int, ports ...int) []observation.Observation {
	var out []observation.Observation
	add := func(at time.Time, attr observation.Attribute, value string, conf int) {
		out = append(out, observation.Observation{Source: observation.SourceActiveTCP, SubjectType: observation.SubjectIPv4,
			Subject: ip, Attribute: attr, Value: value, Confidence: conf, ObservedAt: at})
	}
	for i, p := range ports {
		at := t0.Add(time.Duration(i) * time.Second)
		pp := "tcp/" + strconv.Itoa(p)
		add(at, observation.AttrOpenPort, pp, 85)
		add(at, observation.AttrLiveness, "up", 80)
		if b, ok := banners[p]; ok {
			add(at, observation.AttrServiceBanner, pp+"|"+b, 75)
		}
		for _, s := range silent {
			if s == p {
				add(at, observation.AttrSilentService, pp, 75)
			}
		}
	}
	return out
}

// The same shape built synthetically fires, so the negatives below fail for
// the reason they name and not for some other one.
func TestSyntheticDecoyIsSuspected(t *testing.T) {
	if got := suspects(t, synthetic("192.0.2.50", nil, []int{22, 80}, 22, 80, 445)); len(got) != 1 {
		t.Fatalf("want one suspicion, got %+v", got)
	}
}

// Ordinary devices with the decoy's open ports, answering the way real
// services answer (public behavior, synthetic data), and the edge cases that
// must not be mistaken for a decoy.
func TestOrdinaryDevicesAreNotSuspected(t *testing.T) {
	cases := map[string][]observation.Observation{
		// SSH and web both identify themselves.
		"file server": synthetic("192.0.2.20", map[int]string{
			22: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", 80: "nginx",
		}, nil, 22, 80, 445),
		// A web server without a Server header: it answered, so it is not
		// silent, and SSH spoke anyway.
		"web server without a Server header": synthetic("192.0.2.21", map[int]string{
			22: "SSH-2.0-dropbear_2022.83",
		}, nil, 22, 80, 445),
		// Banners turned off: no banner and no proof of silence anywhere.
		// The prober records nothing, and nothing may be inferred.
		"banners off (SSH, HTTPS, SMB)": synthetic("192.0.2.40", nil, nil, 22, 443, 445),
		"banners off (SSH, HTTP, SMB)":  synthetic("192.0.2.41", nil, nil, 22, 80, 445),
		// An SSH tarpit, or a slow sshd, beside client-first services: 22 is
		// silent, but nothing else that must answer is.
		"ssh tarpit beside TLS and SMB": synthetic("192.0.2.42", nil, []int{22}, 22, 443, 445),
		// A slow SSH daemon with one other service: too little to go on.
		"slow ssh with one other port": synthetic("192.0.2.22", nil, []int{22, 80}, 22, 80),
		// Windows: SMB and RDP never speak first, and there is no SSH.
		"windows": synthetic("192.0.2.23", nil, []int{80}, 445, 3389, 80),
	}
	for name, obs := range cases {
		t.Run(name, func(t *testing.T) {
			if got := suspects(t, obs); len(got) != 0 {
				t.Errorf("not a decoy, but suspected: %+v", got)
			}
		})
	}
}

// Silence proven long ago does not describe the host now.
func TestOldSilenceIsNotEvidence(t *testing.T) {
	obs := synthetic("192.0.2.51", nil, []int{22, 80}, 22, 80, 445)
	snap, now := fold(t, obs)
	if got := decoy.Suspects(snap, obs, now.Add(decoy.EvidenceMaxAge+time.Hour)); len(got) != 0 {
		t.Errorf("week-old silence still suspected: %+v", got)
	}
}

// Silence from an earlier sweep does not count once a later sighting of the
// port was not silent (the grab got bytes, even without a usable banner).
func TestLaterAnswerOutweighsEarlierSilence(t *testing.T) {
	obs := synthetic("192.0.2.52", nil, []int{22, 80}, 22, 80, 445)
	later := t0.Add(time.Hour)
	obs = append(obs, observation.Observation{Source: observation.SourceActiveTCP, SubjectType: observation.SubjectIPv4,
		Subject: "192.0.2.52", Attribute: observation.AttrOpenPort, Value: "tcp/80", Confidence: 85, ObservedAt: later})
	if got := suspects(t, obs); len(got) != 0 {
		t.Errorf("silence older than the port's latest sighting still counted: %+v", got)
	}
}

// An operator's word ends it: a note, a tag or an expected flag on the host
// means someone has said what it is.
func TestOperatorIdentityIsNeverSecondGuessed(t *testing.T) {
	obs := captured(t, false)
	obs = append(obs, observation.Observation{Source: observation.SourceManual, SubjectType: observation.SubjectIPv4,
		Subject: "10.10.0.1", Attribute: observation.AttrNotes, Value: "lab box, leave it", Confidence: 100,
		ObservedAt: obs[len(obs)-1].ObservedAt})
	if got := suspects(t, obs); len(got) != 0 {
		t.Fatalf("the heuristic fired on a host an operator described: %+v", got)
	}
}
