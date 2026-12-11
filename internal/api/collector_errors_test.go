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
