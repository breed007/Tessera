package api

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
)

// A host keyed on its own identifier (2.0 E4) can be annotated and ignored
// like any other: the annotation is recorded against the key, and the ignore
// targets its address, as the provisional ip: key did before.
func TestIdentifierKeyedHostAnnotations(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	const ip = "198.51.100.7"
	id := observation.SSHFingerprintID([]byte("api test host key"))
	sink := observation.NewSink("seed", h.st)
	at := time.Now().Add(-30 * time.Second)
	for _, o := range []struct {
		src  observation.Source
		attr observation.Attribute
		v    string
	}{
		{observation.SourceActiveICMP, observation.AttrLiveness, "up"},
		{observation.SourceActiveSSH, observation.AttrDeviceID, id},
	} {
		if _, err := sink.Record(ctx, o.src, observation.SubjectIPv4, ip, o.attr, o.v, 80, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}

	if code, out := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": id, "display_name": "build runner"}); code != 200 {
		t.Fatalf("annotate → %d %s", code, out)
	}
	code, out := h.do(testToken, "GET", "/api/v1/host?id="+url.QueryEscape(id), nil)
	if code != 200 {
		t.Fatalf("host by id → %d %s", code, out)
	}
	var detail HostDetail
	_ = json.Unmarshal([]byte(out), &detail)
	if detail.Host.StableID != id || detail.Host.DisplayName != "build runner" {
		t.Fatalf("host = %q %q, want the identifier key and the annotation", detail.Host.StableID, detail.Host.DisplayName)
	}

	if code, out := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": id, "ignored": true}); code != 200 {
		t.Fatalf("ignore → %d %s", code, out)
	}
	got := h.list(h.viewer)
	if len(got) != 1 || got[0].Target != ip {
		t.Fatalf("exclusions = %+v, want one on the host's address", got)
	}
	if code, out := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": id, "ignored": false}); code != 200 {
		t.Fatalf("un-ignore → %d %s", code, out)
	}
	if n := len(h.list(h.viewer)); n != 0 {
		t.Errorf("un-ignore left %d exclusions", n)
	}

	// A malformed identifier is refused rather than recorded.
	if code, _ := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": "udn:junk", "notes": "x"}); code != 400 {
		t.Errorf("malformed identifier → %d, want 400", code)
	}
}

// Forgetting a host that was re-keyed to a MAC also clears the annotations
// made while it was keyed on its identifier, or they would come back when the
// device returned without its MAC. A shared identifier's mark is kept.
func TestForgetClearsIdentifierAnnotations(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	const (
		ip  = "198.51.100.30"
		mac = "00:00:5e:00:53:61"
		udn = "udn:00000000-0000-4000-8000-000000000061"
	)
	shared := observation.SSHFingerprintID([]byte("api test shared key"))
	sink := observation.NewSink("seed", h.st)
	at := time.Now().Add(-50 * time.Second)
	rec := func(src observation.Source, sty observation.SubjectType, subj string, attr observation.Attribute, v string) {
		t.Helper()
		if _, err := sink.Record(ctx, src, sty, subj, attr, v, 90, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceActiveICMP, observation.SubjectIPv4, ip, observation.AttrLiveness, "up")
	rec(observation.SourceActiveSSDP, observation.SubjectIPv4, ip, observation.AttrDeviceID, udn)
	rec(observation.SourceActiveSSH, observation.SubjectIPv4, ip, observation.AttrDeviceID, shared)
	rec(observation.SourceReconcile, observation.SubjectHost, shared, observation.AttrDeviceIDShared, "true")
	rec(observation.SourceManual, observation.SubjectHost, udn, observation.AttrDisplayName, "old name")
	rec(observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip)
	if _, err := reconcile.New(h.st, nil, reconcile.Params{}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}

	if code, out := h.do(h.operator, "POST", "/api/v1/host/forget", map[string]any{"stable_id": "mac:" + mac}); code != 200 {
		t.Fatalf("forget → %d %s", code, out)
	}
	left, err := h.st.ForSubjects(ctx, []string{udn, shared})
	if err != nil {
		t.Fatal(err)
	}
	var marks int
	for _, o := range left {
		if o.Subject == udn {
			t.Errorf("forget left %s=%q on %s", o.Attribute, o.Value, udn)
		}
		if o.Attribute == observation.AttrDeviceIDShared {
			marks++
		}
	}
	if marks == 0 {
		t.Error("forget removed the shared identifier's mark")
	}
}

// A merge stored against an identifier key still shows on the host after the
// host is re-keyed to a MAC, so the operator can still split it.
func TestMergedFromFollowsRekey(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	const (
		ip    = "198.51.100.20"
		other = "198.51.100.21"
		mac   = "00:00:5e:00:53:60"
		udn   = "udn:00000000-0000-4000-8000-000000000060"
	)
	sink := observation.NewSink("seed", h.st)
	at := time.Now().Add(-50 * time.Second)
	rec := func(src observation.Source, sty observation.SubjectType, subj string, attr observation.Attribute, v string) {
		t.Helper()
		if _, err := sink.Record(ctx, src, sty, subj, attr, v, 90, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceActiveICMP, observation.SubjectIPv4, ip, observation.AttrLiveness, "up")
	rec(observation.SourceActiveSSDP, observation.SubjectIPv4, ip, observation.AttrDeviceID, udn)
	rec(observation.SourceActiveICMP, observation.SubjectIPv4, other, observation.AttrLiveness, "up")
	if err := h.st.SetMerge(ctx, entity.HostMerge{Secondary: "ip:" + other, Primary: udn}); err != nil {
		t.Fatal(err)
	}
	// The MAC that held the address while the UDN answered there re-keys it.
	rec(observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip)
	if _, err := reconcile.New(h.st, nil, reconcile.Params{}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}

	code, out := h.do(testToken, "GET", "/api/v1/host?id=mac:"+mac, nil)
	if code != 200 {
		t.Fatalf("host → %d %s", code, out)
	}
	var detail HostDetail
	_ = json.Unmarshal([]byte(out), &detail)
	if !slices.ContainsFunc(detail.Addresses, func(a entity.Address) bool { return a.IP == other }) {
		t.Fatalf("addresses = %v; the merge did not apply, so this test proves nothing", detail.Addresses)
	}
	if len(detail.MergedFrom) != 1 || detail.MergedFrom[0] != "ip:"+other {
		t.Errorf("merged_from = %v, want the stored secondary ip:%s", detail.MergedFrom, other)
	}
}

// mergedFromOf rebuilds and returns merged_from for a host.
func mergedFromOf(t *testing.T, h *exclusionHarness, stableID string) []string {
	t.Helper()
	if _, err := reconcile.New(h.st, nil, reconcile.Params{}).Rebuild(context.Background()); err != nil {
		t.Fatal(err)
	}
	code, out := h.do(testToken, "GET", "/api/v1/host?id="+url.QueryEscape(stableID), nil)
	if code != 200 {
		t.Fatalf("host %s → %d %s", stableID, code, out)
	}
	var detail HostDetail
	_ = json.Unmarshal([]byte(out), &detail)
	return detail.MergedFrom
}

// An address that changed hands (DHCP churn) still carries the previous
// device's identifier in the log. The merges stored against that identifier
// are the previous device's, and are not listed on the address's new owner.
func TestMergedFromIgnoresChurnedAddress(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	const (
		churned = "198.51.100.40" // the other device's old address, now this host's
		moved   = "198.51.100.41" // where the other device went
		merged  = "198.51.100.42" // merged into the other device
		mac     = "00:00:5e:00:53:62"
		udn     = "udn:00000000-0000-4000-8000-000000000062"
	)
	sink := observation.NewSink("seed", h.st)
	now := time.Now()
	rec := func(ago time.Duration, src observation.Source, sty observation.SubjectType, subj string, attr observation.Attribute, v string) {
		t.Helper()
		if _, err := sink.Record(ctx, src, sty, subj, attr, v, 90, observation.At(now.Add(-ago))); err != nil {
			t.Fatal(err)
		}
	}
	rec(3*time.Hour, observation.SourceActiveICMP, observation.SubjectIPv4, churned, observation.AttrLiveness, "up")
	rec(3*time.Hour, observation.SourceActiveSSDP, observation.SubjectIPv4, churned, observation.AttrDeviceID, udn)
	rec(2*time.Hour, observation.SourceActiveICMP, observation.SubjectIPv4, moved, observation.AttrLiveness, "up")
	rec(2*time.Hour, observation.SourceActiveSSDP, observation.SubjectIPv4, moved, observation.AttrDeviceID, udn)
	rec(2*time.Hour, observation.SourceActiveICMP, observation.SubjectIPv4, merged, observation.AttrLiveness, "up")
	rec(time.Hour, observation.SourcePassiveDHCP, observation.SubjectMAC, mac, observation.AttrIPBinding, churned)
	if err := h.st.SetMerge(ctx, entity.HostMerge{Secondary: "ip:" + merged, Primary: udn}); err != nil {
		t.Fatal(err)
	}
	if got := mergedFromOf(t, h, "mac:"+mac); len(got) != 0 {
		t.Errorf("merged_from on the address's new owner = %v, want none", got)
	}
	if got := mergedFromOf(t, h, udn); !slices.Equal(got, []string{"ip:" + merged}) {
		t.Errorf("merged_from on %s = %v, want its own merge", udn, got)
	}
}

// A merge stored against an identifier that has since turned out to be
// shared (a cloned host key) names no device, so no host lists it.
func TestMergedFromIgnoresSharedIdentifier(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	const (
		ip     = "198.51.100.50"
		clone  = "198.51.100.51"
		merged = "198.51.100.52"
		mac    = "00:00:5e:00:53:63"
	)
	key := observation.SSHFingerprintID([]byte("api test cloned key"))
	sink := observation.NewSink("seed", h.st)
	at := time.Now().Add(-time.Hour)
	rec := func(src observation.Source, sty observation.SubjectType, subj string, attr observation.Attribute, v string) {
		t.Helper()
		if _, err := sink.Record(ctx, src, sty, subj, attr, v, 90, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	for _, a := range []string{ip, clone} {
		rec(observation.SourceActiveICMP, observation.SubjectIPv4, a, observation.AttrLiveness, "up")
		rec(observation.SourceActiveSSH, observation.SubjectIPv4, a, observation.AttrDeviceID, key)
	}
	rec(observation.SourceActiveICMP, observation.SubjectIPv4, merged, observation.AttrLiveness, "up")
	rec(observation.SourcePassiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip)
	if err := h.st.SetMerge(ctx, entity.HostMerge{Secondary: "ip:" + merged, Primary: key}); err != nil {
		t.Fatal(err)
	}
	if got := mergedFromOf(t, h, "mac:"+mac); len(got) != 0 {
		t.Errorf("merged_from = %v, want none: the merge names a shared identifier", got)
	}
}
