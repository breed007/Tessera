package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
)

// A hidden identifier-only device leaves an address and a MAC newcomer takes
// it. The name the hidden device was seen with at the old address belongs to
// it, not to the newcomer, so a viewer's raw log leaves it out, as the
// device ledger does; the newcomer's own rows stay (2.0 B2 follow-up).
func TestViewerObservationsLeaveOutAHiddenFormerHolder(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	sink := observation.NewSink("seed", h.st)
	const oldIP, newIP, newcomer = "192.0.2.66", "192.0.2.67", "00:00:5e:00:53:66"
	const udn = "udn:00000000-0000-4000-8000-0000000000ee"
	rec := func(at time.Time, src observation.Source, typ observation.SubjectType, subj string, attr observation.Attribute, val string) {
		t.Helper()
		if _, err := sink.Record(ctx, src, typ, subj, attr, val, 90, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Add(-5 * time.Hour)
	rec(at, observation.SourceActiveSSH, observation.SubjectIPv4, oldIP, observation.AttrDeviceID, udn)
	rec(at, observation.SourceActiveRDNS, observation.SubjectIPv4, oldIP, observation.AttrHostname, "zzformer.lan")
	at = time.Now().Add(-2 * time.Hour)
	rec(at, observation.SourceActiveSSH, observation.SubjectIPv4, newIP, observation.AttrDeviceID, udn)
	rec(at, observation.SourceActiveRDNS, observation.SubjectIPv4, newIP, observation.AttrHostname, "zzformer.lan")
	if c, _ := h.create(h.operator, map[string]any{"target": newIP, "reach": "hidden"}); c != 201 {
		t.Fatalf("hide → %d", c)
	}
	at = time.Now().Add(-time.Minute)
	rec(at, observation.SourcePassiveARP, observation.SubjectMAC, newcomer, observation.AttrIPBinding, oldIP)
	rec(at, observation.SourceActiveRDNS, observation.SubjectIPv4, oldIP, observation.AttrHostname, "newcomer-own")
	if _, err := reconcile.New(h.st, nil, reconcile.Params{}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/observations", "/api/v1/observations?q=" + oldIP} {
		_, out := h.do(h.viewer, "GET", path, nil)
		if strings.Contains(out, "zzformer") || strings.Contains(out, "0000000000ee") {
			t.Errorf("viewer %s shows the hidden former holder's rows", path)
		}
		if !strings.Contains(out, "newcomer-own") {
			t.Errorf("viewer %s lost the newcomer's own row", path)
		}
	}
	if _, out := h.do(h.operator, "GET", "/api/v1/observations?include_hidden=true", nil); !strings.Contains(out, "zzformer") {
		t.Error("the operator lost the raw log with include_hidden")
	}
}
