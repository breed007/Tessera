package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/coverage"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/health"
)

// A collector's raw error names its configuration (a lease file's path, a
// server's address). A viewer is given only the plain sentences, on every
// endpoint that carries one; an operator sees the raw text (2.0 U6).
func TestViewerGetsNoRawCollectorError(t *testing.T) {
	const raw = `read /srv/leases/zz-lease-path.leases: permission denied`
	const rawURL = `Get "http://192.0.2.53:5380/api/zones/list?token=redacted": connection refused`
	h := newExclusionHarness(t, func(o *Options) {
		o.Coverage = func(context.Context) (coverage.Report, error) {
			return coverage.Build(time.Now(), nil, []health.Collector{{Name: "dhcp-leases", State: health.StateUnreachable,
				Error: raw, Reason: "Could not be read."}}, coverage.Visibility{
				Statuses: []collector.Status{{Name: "dns", State: "error", Err: rawURL, LastRun: time.Now()}},
			}), nil
		}
		o.Statuses = func() []collector.Status {
			return []collector.Status{{Name: "dns", State: "error", Err: rawURL, Detail: "idle"}}
		}
	})
	if err := h.st.AppendEvents(context.Background(), []entity.Event{{At: time.Now(), Kind: entity.EventCollectorUnreachable,
		Target: "dns", Message: "dns could not be read. Devices only it reports are not marked offline.", New: rawURL}}); err != nil {
		t.Fatal(err)
	}
	paths := []string{"/api/v1/coverage", "/api/v1/status", "/api/v1/events", "/api/v1/events/summary?range=7d",
		"/api/v1/events/summary?range=7d&group=collectors"}
	for _, p := range paths {
		code, body := h.do(h.viewer, "GET", p, nil)
		if code != http.StatusOK {
			t.Fatalf("viewer %s → %d %s", p, code, body)
		}
		for _, leak := range []string{"zz-lease-path", "192.0.2.53"} {
			if strings.Contains(body, leak) {
				t.Errorf("viewer %s shows the raw error (%s): %s", p, leak, body)
			}
		}
		if p != "/api/v1/status" && !strings.Contains(body, "could not be read") && !strings.Contains(body, "Could not be read") && !strings.Contains(body, "collector") {
			t.Errorf("viewer %s lost the plain sentence: %s", p, body)
		}
	}
	for _, p := range paths {
		_, body := h.do(h.operator, "GET", p, nil)
		if !strings.Contains(body, "192.0.2.53") {
			t.Errorf("operator %s should see the raw (redacted) error: %s", p, body)
		}
	}
}

// An unreadable honeypot list reaches the coverage and status endpoints. A
// viewer gets the plain sentence, counting only the exclusions a viewer may
// see, and never the detail; an operator gets both.
func TestHoneypotListUnreadByRole(t *testing.T) {
	const raw = "zz-honeypot-detail: device_guard.decoys was a string"
	since := time.Now().Add(-2 * time.Hour).UTC().Truncate(time.Second)
	unifi := func() collector.Status {
		return collector.Status{Name: "unifi", State: "ok", LastRun: time.Now(),
			Warning: &collector.Warning{ID: collector.WarnHoneypotUnread, Since: since, Detail: raw}}
	}
	var h *exclusionHarness
	h = newExclusionHarness(t, func(o *Options) {
		o.Coverage = func(ctx context.Context) (coverage.Report, error) {
			xs, err := h.st.ListExclusions(ctx)
			if err != nil {
				return coverage.Report{}, err
			}
			return coverage.Build(time.Now(), nil, nil, coverage.Visibility{CaptureBuilt: true, SensorEnabled: true,
				Statuses: []collector.Status{unifi()}, Exclusions: xs}), nil
		}
		o.Statuses = func() []collector.Status { return []collector.Status{unifi()} }
	})
	ctx := context.Background()
	for _, ip := range []string{exIPa, exIPb} {
		if _, err := h.st.AddExclusion(ctx, entity.Exclusion{Target: ip, Kind: entity.TargetIP, Reach: entity.ReachNoProbe,
			Origin: entity.OriginController, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	// Hiding the device at exIPa hides its controller exclusion from a viewer.
	if code, body := h.create(h.operator, map[string]any{"target": exMACa, "reach": "hidden"}); code != http.StatusCreated {
		t.Fatalf("hide → %d %+v", code, body)
	}
	sentence := "honeypot list has not been readable since " + since.Format(time.RFC3339)
	_, op := h.do(h.operator, "GET", "/api/v1/coverage", nil)
	if !strings.Contains(op, sentence) || !strings.Contains(op, "keeping the 2 honeypot exclusions") || !strings.Contains(op, "zz-honeypot-detail") {
		t.Errorf("operator coverage: %s", op)
	}
	_, vw := h.do(h.viewer, "GET", "/api/v1/coverage", nil)
	if !strings.Contains(vw, sentence) || !strings.Contains(vw, "keeping the 1 honeypot exclusion it") {
		t.Errorf("viewer coverage lacks the plain sentence with the visible count: %s", vw)
	}
	for _, p := range []string{"/api/v1/coverage", "/api/v1/status"} {
		if _, body := h.do(h.viewer, "GET", p, nil); strings.Contains(body, "zz-honeypot-detail") {
			t.Errorf("viewer %s shows the detail: %s", p, body)
		}
		if _, body := h.do(h.operator, "GET", p, nil); !strings.Contains(body, "zz-honeypot-detail") {
			t.Errorf("operator %s lacks the detail: %s", p, body)
		}
	}
}
