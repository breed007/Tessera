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

// fold writes observations through the ordinary sink, runs the real
// reconciler, and returns the entity snapshot.
func fold(t *testing.T, obs []observation.Observation) entity.Snapshot {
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
	last := time.Time{}
	for _, o := range obs {
		if _, err := sink.Record(ctx, o.Source, o.SubjectType, o.Subject, o.Attribute, o.Value, o.Confidence, observation.At(o.ObservedAt)); err != nil {
			t.Fatal(err)
		}
		if o.ObservedAt.After(last) {
			last = o.ObservedAt
		}
	}
	recon := reconcile.New(st, nil, reconcile.Params{Now: func() time.Time { return last.Add(time.Minute) }})
	if _, err := recon.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := st.LoadEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func captured(t *testing.T, keepController bool) []observation.Observation {
	t.Helper()
	f, err := fixture.Load(capturedFixture)
	if err != nil {
		t.Fatal(err)
	}
	var out []observation.Observation
	for _, o := range f.Replay(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)) {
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
	got := decoy.Suspects(fold(t, captured(t, false)))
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
	if got := decoy.Suspects(fold(t, captured(t, true))); len(got) != 0 {
		t.Fatalf("the heuristic fired on a controller-identified host: %+v", got)
	}
}

// synthetic builds an ordinary device's prober observations: the same open
// ports as the captured decoy, answered the way real services answer.
func synthetic(ip string, banners map[int]string, ports ...int) []observation.Observation {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var out []observation.Observation
	for i, p := range ports {
		at := t0.Add(time.Duration(i) * time.Second)
		pp := "tcp/" + strconv.Itoa(p)
		out = append(out,
			observation.Observation{Source: observation.SourceActiveTCP, SubjectType: observation.SubjectIPv4, Subject: ip,
				Attribute: observation.AttrOpenPort, Value: pp, Confidence: 85, ObservedAt: at},
			observation.Observation{Source: observation.SourceActiveTCP, SubjectType: observation.SubjectIPv4, Subject: ip,
				Attribute: observation.AttrLiveness, Value: "up", Confidence: 80, ObservedAt: at})
		if b, ok := banners[p]; ok {
			out = append(out, observation.Observation{Source: observation.SourceActiveTCP, SubjectType: observation.SubjectIPv4, Subject: ip,
				Attribute: observation.AttrServiceBanner, Value: pp + "|" + b, Confidence: 75, ObservedAt: at})
		}
	}
	return out
}

// Ordinary devices with the decoy's open ports (22, 80, 445). Their behavior
// is public and synthetic here: an SSH server sends its identification string
// on connect (RFC 4253 §4.2), and a web server answers HEAD.
func TestOrdinaryDevicesWithTheSamePortsAreNotSuspected(t *testing.T) {
	cases := map[string][]observation.Observation{
		// A Linux file server: SSH and web both identify themselves.
		"file server": synthetic("192.0.2.20", map[int]string{
			22: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", 80: "nginx",
		}, 22, 80, 445),
		// An embedded device whose web server sends no Server header: port
		// 80 looks silent to Tessera, but SSH still speaks.
		"web server without a Server header": synthetic("192.0.2.21", map[int]string{
			22: "SSH-2.0-dropbear_2022.83",
		}, 22, 80, 445),
		// A slow SSH daemon with one other service: too little to go on.
		"slow ssh with one other port": synthetic("192.0.2.22", nil, 22, 80),
		// Windows: SMB and RDP never speak first, and there is no SSH.
		"windows": synthetic("192.0.2.23", nil, 445, 3389, 80),
	}
	for name, obs := range cases {
		t.Run(name, func(t *testing.T) {
			if got := decoy.Suspects(fold(t, obs)); len(got) != 0 {
				t.Errorf("an ordinary device was suspected: %+v", got)
			}
		})
	}
}

// An operator's word ends it: a note, a tag or an expected flag on the host
// means someone has said what it is.
func TestOperatorIdentityIsNeverSecondGuessed(t *testing.T) {
	obs := captured(t, false)
	obs = append(obs, observation.Observation{Source: observation.SourceManual, SubjectType: observation.SubjectIPv4,
		Subject: "10.10.0.1", Attribute: observation.AttrNotes, Value: "lab box, leave it", Confidence: 100,
		ObservedAt: obs[len(obs)-1].ObservedAt})
	if got := decoy.Suspects(fold(t, obs)); len(got) != 0 {
		t.Fatalf("the heuristic fired on a host an operator described: %+v", got)
	}
}
