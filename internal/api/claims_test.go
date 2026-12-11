package api

import (
	"context"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// Synthetic data only: RFC 7042 documentation MACs, RFC 5737 addresses and
// made-up names.
const (
	claimMAC = "00:00:5e:00:53:12"
	claimIP  = "192.0.2.12"
)

// setupClaims seeds one device that two sources describe differently: the
// controller and mDNS disagree about its model, and a third source calls it
// something else entirely.
func setupClaims(t *testing.T) *httptest.Server {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "claims.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 8, 14, 9, 0, 0, 0, time.UTC)
	sink := observation.NewSink("seed", st)
	rec := func(at time.Time, src observation.Source, a observation.Attribute, v string, c int) {
		t.Helper()
		if _, err := sink.Record(ctx, src, observation.SubjectMAC, claimMAC, a, v, c, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	rec(t0, observation.SourceUniFi, observation.AttrIPBinding, claimIP, 90)
	rec(t0, observation.SourceUniFi, observation.AttrOUIVendor, "Example Storage Inc.", 90)
	rec(t0, observation.SourceUniFi, observation.AttrDeviceClass, "NAS", 75)
	rec(t0, observation.SourceUniFi, observation.AttrModel, "ES-410", 70)
	rec(t0.Add(time.Hour), observation.SourcePassiveMDNS, observation.AttrDeviceClass, "nas", 85)
	rec(t0.Add(time.Hour), observation.SourcePassiveMDNS, observation.AttrModel, "ES-420", 85)
	rec(t0.Add(2*time.Hour), observation.SourceFingerbank, observation.AttrDeviceClass, "router", 60)
	rec(t0.Add(2*time.Hour), observation.SourcePassiveDHCP, observation.AttrHostname, "basement-store", 60)

	recon := reconcile.New(st, nil, reconcile.Params{Now: func() time.Time { return t0.Add(3 * time.Hour) }})
	if _, err := recon.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, _ := secret.New(secret.GenerateKey())
	srv := New(Options{
		ListenAddr:      "127.0.0.1:0",
		Token:           testToken,
		Accounts:        account.NewManager(st),
		Settings:        settings.New(st, cipher),
		EffectiveConfig: config.Default(),
		Store:           st,
		Reconcile:       func(ctx context.Context) error { _, e := recon.Rebuild(ctx); return e },
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	return ts
}

func claimByKind(t *testing.T, cs []Claim, kind string) Claim {
	t.Helper()
	for _, c := range cs {
		if c.Kind == kind {
			return c
		}
	}
	t.Fatalf("no %s claim in %+v", kind, cs)
	return Claim{}
}

func sourceFor(c Claim, source, value string) (ClaimSource, bool) {
	for _, s := range c.Sources {
		if s.Source == source && s.Value == value {
			return s, true
		}
	}
	return ClaimSource{}, false
}

// TestHostReadCarriesClaims is the U3 contract: GET /api/v1/host gains
// claims[], one per thing the ledger shows, each with its value, the sources
// behind it, a confidence, and any open disagreement.
func TestHostReadCarriesClaims(t *testing.T) {
	ts := setupClaims(t)
	d := getJSON[HostDetail](t, ts.URL+"/api/v1/host?id="+url.QueryEscape("mac:"+claimMAC))

	var kinds []string
	for _, c := range d.Claims {
		kinds = append(kinds, c.Kind)
	}
	want := []string{claimKind, claimModel, claimVendor, claimOS, claimIdentity, claimName, claimAddress}
	if len(kinds) != len(want) {
		t.Fatalf("claim kinds = %v, want %v", kinds, want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("claim kinds = %v, want %v", kinds, want)
		}
	}

	if d.Family != "compute" {
		t.Errorf("family = %q, want compute for a NAS", d.Family)
	}
	kind := claimByKind(t, d.Claims, claimKind)
	if kind.Value != d.Host.DeviceClass || kind.Value == "" {
		t.Errorf("kind value = %q, want the host's class %q", kind.Value, d.Host.DeviceClass)
	}
	if kind.Confidence != d.Host.Confidence || kind.Confidence == 0 {
		t.Errorf("kind confidence = %d, want the host's %d", kind.Confidence, d.Host.Confidence)
	}
	// Two spellings of one class are one value: the controller and mDNS agree.
	for _, src := range []string{"unifi", "passive_mdns"} {
		if s, ok := sourceFor(kind, src, kind.Value); !ok || !s.Agrees {
			t.Errorf("kind: %s should agree with %q; sources %+v", src, kind.Value, kind.Sources)
		}
	}
	if s, ok := sourceFor(kind, "fingerbank", deviceclass.RouterGateway); !ok || s.Agrees || s.Count != 1 || s.Confidence != 60 {
		t.Errorf("kind: the dissenting source should be listed, not agreeing; got %+v", s)
	}
	if !kind.Sources[0].Agrees {
		t.Error("kind: the held value's sources come first")
	}
	if kind.Conflict == nil || !kind.Conflict.Identity {
		t.Errorf("kind conflict = %+v, want an open disagreement about what it is", kind.Conflict)
	}

	model := claimByKind(t, d.Claims, claimModel)
	if model.Value != d.Host.Model || model.Value == "" {
		t.Errorf("model value = %q, want %q", model.Value, d.Host.Model)
	}
	if model.Conflict == nil || model.Conflict.Attribute != "model" {
		t.Errorf("model conflict = %+v, want one on model", model.Conflict)
	}
	if model.By == "" || model.Confidence == 0 || model.FirstSeen == nil || model.LastSeen == nil {
		t.Errorf("model claim lacks provenance: %+v", model)
	}

	vendor := claimByKind(t, d.Claims, claimVendor)
	if vendor.Value != "Example Storage" || vendor.By != "unifi" {
		t.Errorf("vendor = %q by %q, want Example Storage by unifi (legal form dropped)", vendor.Value, vendor.By)
	}
	if s, ok := sourceFor(vendor, "unifi", "Example Storage"); !ok || !s.Agrees {
		t.Errorf("vendor sources = %+v", vendor.Sources)
	}

	id := claimByKind(t, d.Claims, claimIdentity)
	if id.Value != claimMAC || id.Detail != "mac" || id.FirstSeen == nil {
		t.Errorf("identity = %+v, want the MAC, kind mac, with a first-seen time", id)
	}
	if _, ok := sourceFor(id, "unifi", claimMAC); !ok {
		t.Errorf("identity sources = %+v, want the controller", id.Sources)
	}

	name := claimByKind(t, d.Claims, claimName)
	if name.Value != "basement-store" || name.By != "passive_dhcp" {
		t.Errorf("name = %q by %q", name.Value, name.By)
	}

	addr := claimByKind(t, d.Claims, claimAddress)
	if addr.Value != claimIP || addr.Detail != "active" {
		t.Errorf("address = %q (%s), want %s active", addr.Value, addr.Detail, claimIP)
	}
	if _, ok := sourceFor(addr, "unifi", claimIP); !ok {
		t.Errorf("address sources = %+v", addr.Sources)
	}

	// Every claim carries a sources array, never null, so a client can
	// iterate without a guard.
	for _, c := range d.Claims {
		if c.Sources == nil {
			t.Errorf("%s claim has nil sources", c.Kind)
		}
	}
}

// TestClaimConflictFollowsResolution: a resolved disagreement leaves the
// ledger, the same way it leaves the conflicts list.
func TestClaimConflictFollowsResolution(t *testing.T) {
	ts := setupClaims(t)
	hostURL := ts.URL + "/api/v1/host?id=" + url.QueryEscape("mac:"+claimMAC)
	before := claimByKind(t, getJSON[HostDetail](t, hostURL).Claims, claimModel)
	if before.Conflict == nil {
		t.Fatal("model conflict missing before resolution")
	}
	r := authPost(t, ts.URL+"/api/conflict/resolve", map[string]any{
		"subject": "mac:" + claimMAC, "attribute": "model",
		"value": "ES-420", "source": "passive_mdns",
	})
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("resolve -> %d", r.StatusCode)
	}
	after := claimByKind(t, getJSON[HostDetail](t, hostURL).Claims, claimModel)
	if after.Conflict != nil {
		t.Errorf("model conflict = %+v after resolution, want none", after.Conflict)
	}
	if after.Value != "ES-420" || after.By != "manual" {
		t.Errorf("model after resolution = %q by %q, want ES-420 by manual", after.Value, after.By)
	}
}

// TestClearHandsClaimsBack: an operator's correction can be taken back, and
// the sources' answer shows again. Recording an empty value could not do it.
func TestClearHandsClaimsBack(t *testing.T) {
	ts := setupClaims(t)
	id := "mac:" + claimMAC
	hostURL := ts.URL + "/api/v1/host?id=" + url.QueryEscape(id)
	before := getJSON[HostDetail](t, hostURL).Claims
	origKind, origModel := claimByKind(t, before, claimKind), claimByKind(t, before, claimModel)

	post := func(body map[string]any, want int) {
		t.Helper()
		body["stable_id"] = id
		r := authPost(t, ts.URL+"/api/v1/host/annotate", body)
		r.Body.Close()
		if r.StatusCode != want {
			t.Fatalf("annotate %v -> %d, want %d", body, r.StatusCode, want)
		}
	}

	// Changing one claim leaves the others with their sources.
	post(map[string]any{"device_class": "printer", "model": "ES-999", "display_name": "Front store"}, 200)
	got := getJSON[HostDetail](t, hostURL).Claims
	if k := claimByKind(t, got, claimKind); k.Value != "printer" || k.By != "manual" {
		t.Fatalf("kind after correction = %q by %q", k.Value, k.By)
	}

	// Clearing hands each back: the source's value and source return.
	post(map[string]any{"clear": []string{"device_class", "model", "display_name"}}, 200)
	got = getJSON[HostDetail](t, hostURL).Claims
	k, m, n := claimByKind(t, got, claimKind), claimByKind(t, got, claimModel), claimByKind(t, got, claimName)
	if k.Value != origKind.Value || k.By == "manual" {
		t.Errorf("kind after clear = %q by %q, want %q from a source", k.Value, k.By, origKind.Value)
	}
	if m.Value != origModel.Value || m.By == "manual" {
		t.Errorf("model after clear = %q by %q, want %q from a source", m.Value, m.By, origModel.Value)
	}
	if n.Value != "basement-store" || n.By != "passive_dhcp" {
		t.Errorf("name after clear = %q by %q", n.Value, n.By)
	}
	for _, c := range got {
		for _, s := range c.Sources {
			if s.Source == "manual" && (c.Kind == claimKind || c.Kind == claimModel || c.Kind == claimName) {
				t.Errorf("%s still lists a manual answer %q after clear", c.Kind, s.Value)
			}
		}
	}

	// A settled disagreement is handed back too, and opens again.
	r := authPost(t, ts.URL+"/api/conflict/resolve", map[string]any{"subject": id, "attribute": "model", "value": "ES-420", "source": "passive_mdns"})
	r.Body.Close()
	post(map[string]any{"clear": []string{"model"}}, 200)
	if m := claimByKind(t, getJSON[HostDetail](t, hostURL).Claims, claimModel); m.Conflict == nil || m.By == "manual" {
		t.Errorf("model after clearing a resolution = %+v, want the open disagreement back", m)
	}

	post(map[string]any{"clear": []string{"notes"}}, 400)
	post(map[string]any{"clear": []string{"model"}, "model": "ES-1"}, 400)
}

// TestBuildClaimsEdges covers what the seeded device does not: an inferred
// kind with its rules, a component name that is no model, a maker read from
// the registry, an identity the device publishes about itself, and a
// conflict on another device.
func TestBuildClaimsEdges(t *testing.T) {
	t0 := time.Date(2026, 11, 30, 8, 14, 0, 0, time.UTC)
	udn := "udn:00000000-0000-4000-8000-000000000001"
	h := entity.Host{
		StableID: udn, DeviceClass: "camera", DeviceClassBy: "inferred",
		DeviceClassRules: []string{"vendor:camera-maker"}, Confidence: 40,
		OSGuess: "Linux", OSGuessBy: "inferred", OSGuessRules: []string{"port:22"},
		FirstSeen: t0, LastSeen: t0.Add(time.Hour),
	}
	ifaces := []entity.Interface{{MAC: "00:00:5e:00:53:20", OUIVendor: "Example Optics"}}
	addrs := []entity.Address{{IP: "198.51.100.20", State: entity.StateStale}}
	obs := []observation.Observation{
		{Source: observation.SourceActiveSSDP, Subject: "198.51.100.20", Attribute: observation.AttrDeviceID, Value: udn, Confidence: 90, ObservedAt: t0},
		{Source: observation.SourceActiveMDNS, Subject: "198.51.100.20", Attribute: observation.AttrModel, Value: "Espressif WM-1", Confidence: 80, ObservedAt: t0},
	}
	open := []entity.Conflict{{Subject: "mac:00:00:5e:00:53:99", Attribute: "device_class", ValueA: "a", SourceA: "unifi", ValueB: "b", SourceB: "fingerbank"}}

	cs := buildClaims(h, ifaces, addrs, obs, open)

	kind := claimByKind(t, cs, claimKind)
	if kind.By != "inferred" || len(kind.Rules) != 1 || kind.Rules[0] != "vendor:camera-maker" || kind.Confidence != 40 {
		t.Errorf("inferred kind = %+v, want by inferred with its rule and the host's confidence", kind)
	}
	if len(kind.Sources) != 0 {
		t.Errorf("inferred kind sources = %+v, want none (no source said it)", kind.Sources)
	}
	if kind.Conflict != nil {
		t.Error("a conflict on another device attached to this one")
	}

	// The OS was inferred after a kind was found, so the host's figure is the
	// kind's, not the OS's: no confidence rather than a borrowed one.
	if osc := claimByKind(t, cs, claimOS); osc.Confidence != 0 || osc.Rules[0] != "port:22" {
		t.Errorf("os = %+v", osc)
	}

	model := claimByKind(t, cs, claimModel)
	if model.Value != "" || len(model.Sources) != 0 {
		t.Errorf("model = %+v, want empty: a component name is no model", model)
	}

	vendor := claimByKind(t, cs, claimVendor)
	if vendor.Value != "Example Optics" || vendor.By != sourceOUIRegistry {
		t.Errorf("vendor = %+v, want the registry's maker", vendor)
	}

	id := claimByKind(t, cs, claimIdentity)
	if id.Value != udn || id.Detail != "udn" || id.By != "active_ssdp" || id.Confidence != 90 {
		t.Errorf("identity = %+v, want the UDN from the SSDP probe", id)
	}
	if id.FirstSeen == nil || !id.FirstSeen.Equal(t0) {
		t.Errorf("identity first seen = %v, want the device's", id.FirstSeen)
	}

	addr := claimByKind(t, cs, claimAddress)
	if addr.Detail != "stale" || len(addr.Sources) != 2 {
		t.Errorf("address = %+v, want stale with both sources that saw the address", addr)
	}

	for _, c := range cs {
		if c.Kind == claimFirmware {
			t.Error("a firmware claim with nothing behind it")
		}
	}
}

// TestClaimConfidenceIsNeverBorrowed: host.Confidence holds one claim's
// figure. When a source states the OS and inference fills the kind, the
// number is the OS's; the inferred kind must not show it as its own. An
// operator's own value reads as theirs, not as a decayed figure.
func TestClaimConfidenceIsNeverBorrowed(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := entity.Host{
		StableID: "mac:00:00:5e:00:53:31", DeviceClass: "server", DeviceClassBy: "inferred",
		DeviceClassRules: []string{"port:ssh"}, OSGuess: "Linux", OSGuessBy: "unifi", Confidence: 80,
	}
	obs := []observation.Observation{{Source: observation.SourceUniFi, Subject: "00:00:5e:00:53:31", Attribute: observation.AttrOSGuess, Value: "Linux", Confidence: 85, ObservedAt: at}}
	cs := buildClaims(h, nil, nil, obs, nil)
	if k := claimByKind(t, cs, claimKind); k.Confidence != 0 {
		t.Errorf("inferred kind confidence = %d, want 0 (80 belongs to the OS)", k.Confidence)
	}
	if o := claimByKind(t, cs, claimOS); o.Confidence != 80 {
		t.Errorf("os confidence = %d, want the host's 80", o.Confidence)
	}

	// An operator's kind: their stated confidence, whatever the decayed figure.
	h = entity.Host{StableID: "mac:00:00:5e:00:53:32", DeviceClass: "printer", DeviceClassBy: "manual", Confidence: 0}
	obs = []observation.Observation{{Source: observation.SourceManual, Subject: "mac:00:00:5e:00:53:32", Attribute: observation.AttrDeviceClass, Value: "printer", Confidence: 100, ObservedAt: at}}
	if k := claimByKind(t, buildClaims(h, nil, nil, obs, nil), claimKind); k.By != "manual" || k.Confidence != 100 {
		t.Errorf("manual kind = %q at %d, want manual at 100", k.By, k.Confidence)
	}
}

// TestClaimValuesCompareExactly: a value is held exactly as a source sent it,
// stray spaces included, so that source must count as agreeing with it.
func TestClaimValuesCompareExactly(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := entity.Host{StableID: "mac:00:00:5e:00:53:30", Firmware: "2.1 "}
	obs := []observation.Observation{{Source: observation.SourceUniFi, Subject: "00:00:5e:00:53:30", Attribute: observation.AttrFirmware, Value: "2.1 ", Confidence: 70, ObservedAt: at}}
	f := claimByKind(t, buildClaims(h, nil, nil, obs, nil), claimFirmware)
	if f.By != "unifi" || len(f.Sources) != 1 || !f.Sources[0].Agrees {
		t.Errorf("firmware = %+v, want held by the source that sent it", f)
	}
}

// TestClaimModelIsComparedCleaned: the reconciler holds a model cleaned of
// stray space and control characters (naming.Clean), so the source that sent
// it untidy still agrees, and one that is nothing but such characters is no
// answer at all.
func TestClaimModelIsComparedCleaned(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h := entity.Host{StableID: "mac:00:00:5e:00:53:30", Model: "ES-410 Desk"}
	obs := []observation.Observation{
		{Source: observation.SourceUniFi, Subject: "00:00:5e:00:53:30", Attribute: observation.AttrModel, Value: " ES-410\x00 Desk ", Confidence: 70, ObservedAt: at},
		{Source: observation.SourcePassiveMDNS, Subject: "00:00:5e:00:53:30", Attribute: observation.AttrModel, Value: "\x01​ ", Confidence: 80, ObservedAt: at},
	}
	m := claimByKind(t, buildClaims(h, nil, nil, obs, nil), claimModel)
	if m.By != "unifi" || len(m.Sources) != 1 || !m.Sources[0].Agrees || m.Sources[0].Value != "ES-410 Desk" {
		t.Errorf("model = %+v, want held by the source that sent it, and no empty answer", m)
	}
}
