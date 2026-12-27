package api

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/observation"
)

// A hidden exclusion on an address with no device yet keeps that address
// from a viewer from the moment the controller declares a decoy there, not
// from the next reconcile (2.0.1 item 10, QA's sequence): the controller's
// no-probe exclusion, its change-history entry and the controller's
// observations all name the address before the entity layer has it.
func TestHiddenAddressIsHiddenBeforeTheNextReconcile(t *testing.T) {
	var reg *exclusion.Registry
	h := newExclusionHarness(t, func(o *Options) {
		reg = exclusion.New(o.Store, nil)
		o.Exclusions = reg
	})
	ctx := context.Background()
	// seenOnly is in the hidden range and only in the log: no exclusion
	// names it, so only the recent-address match can keep it out.
	const decoy, inRange, seenOnly, rng = "192.0.2.77", "198.51.100.9", "198.51.100.10", "198.51.100.0/24"
	for _, target := range []string{decoy, rng} {
		if code, _ := h.create(h.operator, map[string]any{"target": target, "reach": "hidden", "reason": "lab"}); code != http.StatusCreated {
			t.Fatalf("create %s → %d", target, code)
		}
	}
	// The controller sync: a no-probe exclusion on each decoy, then the
	// collector's decoy observations. No reconcile runs.
	if err := reg.SyncController(ctx, h.st, "unifi",
		[]exclusion.ControllerTarget{{Addr: netip.MustParseAddr(decoy), Reason: "honeypot"}, {Addr: netip.MustParseAddr(inRange), Reason: "honeypot"}}); err != nil {
		t.Fatal(err)
	}
	sink := observation.NewSink("unifi", h.st)
	for _, ip := range []string{decoy, inRange, seenOnly} {
		if _, err := sink.Record(ctx, observation.SourceUniFi, observation.SubjectIPv4, ip, observation.AttrDeviceClass, "decoy", 90, observation.At(time.Now())); err != nil {
			t.Fatal(err)
		}
	}

	for _, path := range []string{"/api/exclusions", "/api/events", "/api/events/summary", "/api/observations"} {
		code, body := h.do(h.viewer, "GET", path, nil)
		if code != http.StatusOK {
			t.Errorf("viewer %s → %d", path, code)
			continue
		}
		for _, ip := range []string{decoy, inRange, seenOnly} {
			if strings.Contains(body, ip) {
				t.Errorf("viewer %s names hidden %s before the reconcile: %s", path, ip, body)
			}
		}
	}
	// A device outside the hidden range is still shown.
	if _, err := sink.Record(ctx, observation.SourceUniFi, observation.SubjectIPv4, "198.51.101.5", observation.AttrDeviceClass, "camera", 90, observation.At(time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, body := h.do(h.viewer, "GET", "/api/observations", nil); !strings.Contains(body, "198.51.101.5") {
		t.Errorf("an address outside the hidden range was hidden: %s", body)
	}
	// The operator still sees the controller's exclusions.
	_, body := h.do(h.operator, "GET", "/api/exclusions", nil)
	if !strings.Contains(body, decoy) {
		t.Errorf("operator list lost the controller exclusion: %s", body)
	}
}
