package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// An FQDN exclusion that names a hidden device's hostname stays out of a
// viewer's list after the operator labels the device: the label replaces the
// hostname as the display name, but the hostname still names it (2.0 B2).
func TestViewerExclusionsMatchAHiddenDevicesHostname(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	sink := observation.NewSink("seed", h.st)
	if _, err := sink.Record(ctx, observation.SourcePassiveDHCP, observation.SubjectMAC, exMACb, observation.AttrHostname, "zzbenchbox", 90, observation.At(time.Now().Add(-time.Minute))); err != nil {
		t.Fatal(err)
	}
	if _, err := h.recon.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	if code, _ := h.create(h.operator, map[string]any{"target": exMACb, "reach": "hidden"}); code != 201 {
		t.Fatalf("hide → %d", code)
	}
	const fqdn = "zzbenchbox.example.net"
	if _, err := h.st.AddExclusion(ctx, entity.Exclusion{Target: fqdn, Kind: entity.TargetFQDN, Reach: entity.ReachNoAlert,
		Origin: entity.OriginOperator, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if code, _ := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": "mac:" + exMACb, "display_name": "Bench unit"}); code != 200 {
		t.Fatalf("label → %d", code)
	}
	if _, err := h.recon.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	if _, out := h.do(h.viewer, "GET", "/api/v1/exclusions", nil); strings.Contains(out, fqdn) {
		t.Errorf("viewer exclusions list %s, which names the hidden device", fqdn)
	}
	if _, out := h.do(h.operator, "GET", "/api/v1/exclusions", nil); !strings.Contains(out, fqdn) {
		t.Errorf("operator lost %s", fqdn)
	}
}
