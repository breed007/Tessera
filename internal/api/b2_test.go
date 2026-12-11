package api

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// An event recorded while a hidden device was still keyed by its address
// carries the "ip:" key, not the MAC. A viewer must not see it in the event
// history or the changes summary (2.0 B2).
func TestViewerEventsOmitAHiddenDevicesFormerAddressKey(t *testing.T) {
	h := newExclusionHarness(t)
	if code, _ := h.create(h.operator, map[string]any{"target": exMACa, "reach": "hidden"}); code != http.StatusCreated {
		t.Fatalf("create → %d", code)
	}
	const marker = "zzformerkey"
	h.appendEvents(entity.Event{Kind: entity.EventNewDevice, StableID: "ip:" + exIPa, Message: marker})
	for _, p := range []string{"/api/v1/events", "/api/v1/events/summary?since=24h", "/api/v1/events/summary?since=24h&group=appeared"} {
		code, out := h.do(h.viewer, "GET", p, nil)
		if code != 200 {
			t.Fatalf("viewer %s → %d", p, code)
		}
		if strings.Contains(out, marker) || strings.Contains(out, "ip:"+exIPa) {
			t.Errorf("viewer %s shows the hidden device's event: %s", p, out)
		}
	}
	if _, out := h.do(h.operator, "GET", "/api/v1/events?include_hidden=true", nil); !strings.Contains(out, marker) {
		t.Errorf("operator with include_hidden lost the event: %s", out)
	}
}

// A model the operator sets settles the claim: no open conflict with the
// source that said otherwise, which is still listed (2.0 B2).
func TestOperatorModelSettlesTheClaim(t *testing.T) {
	r := newClearRig(t)
	const mac, ip = "00:00:5e:00:53:71", "192.0.2.71"
	r.rec(0, observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip, 95)
	r.rec(0, observation.SourceUniFi, observation.SubjectMAC, mac, observation.AttrModel, "Bench Cam 4", 90)
	r.refresh()
	r.annotate(map[string]any{"stable_id": "mac:" + mac, "model": "Bench Doorbell"})
	m := claimByKind(t, r.claims("mac:"+mac), claimModel)
	if m.Value != "Bench Doorbell" || m.Conflict != nil {
		t.Errorf("model claim %q conflict %+v, want the operator's value and no open conflict", m.Value, m.Conflict)
	}
	also := false
	for _, s := range m.Sources {
		if s.Source == string(observation.SourceUniFi) && s.Value == "Bench Cam 4" && !s.Agrees {
			also = true
		}
	}
	if !also {
		t.Errorf("sources %+v, want unifi's value listed as also said", m.Sources)
	}
}

// A clear of two fields, only one of them the operator's, says which one went
// back to the sources (2.0 B2).
func TestClearReportsWhichFieldsWereHandedBack(t *testing.T) {
	r := newClearRig(t)
	const mac, ip = "00:00:5e:00:53:72", "192.0.2.72"
	r.rec(0, observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip, 95)
	r.rec(0, observation.SourceUniFi, observation.SubjectMAC, mac, observation.AttrDeviceClass, "camera", 90)
	r.refresh()
	r.annotate(map[string]any{"stable_id": "mac:" + mac, "model": "Bench Doorbell"})
	reply := r.annotate(map[string]any{"stable_id": "mac:" + mac, "clear": []string{"device_class", "model"}})
	back, _ := reply["handed_back"].([]any)
	if len(back) != 1 || back[0] != "model" {
		t.Errorf("handed_back = %v, want only model", reply["handed_back"])
	}
}

// An identifier left on an address by a device since forgotten resolves to no
// host, but only one presented by more than one live host is shared. Treated as
// shared, the forgotten device's annotations would be pulled into the next
// holder's ledger and its clear (2.0 B2).
func TestSharedMeansPresentedByTwoLiveHosts(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "shared.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	const ip1, ip2 = "192.0.2.61", "192.0.2.62"
	const gone = "udn:00000000-0000-4000-8000-000000000061"
	const both = "udn:00000000-0000-4000-8000-000000000062"
	sink := observation.NewSink("seed", st)
	for _, r := range [][2]string{{ip1, gone}, {ip1, both}, {ip2, both}} {
		if _, err := sink.Record(ctx, observation.SourceActiveSSDP, observation.SubjectIPv4, r[0], observation.AttrDeviceID, r[1], observation.ConfDeviceIDHigh); err != nil {
			t.Fatal(err)
		}
	}
	one, two := int64(1), int64(2)
	snap := entity.Snapshot{
		Hosts:     []entity.Host{{ID: 1, StableID: "mac:00:00:5e:00:53:61"}, {ID: 2, StableID: "mac:00:00:5e:00:53:62"}},
		Addresses: []entity.Address{{IP: ip1, HostID: &one}, {IP: ip2, HostID: &two}},
	}
	srv := New(Options{ListenAddr: "127.0.0.1:0", Token: testToken, Store: st, EffectiveConfig: config.Default()})
	_, _, shared, err := srv.hostObservations(ctx, snap, snap.Hosts[0])
	if err != nil {
		t.Fatal(err)
	}
	if shared[gone] || !shared[both] {
		t.Errorf("shared = %v, want only %s", shared, both)
	}
}
