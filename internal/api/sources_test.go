package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/coverage"
	"github.com/breed007/Tessera/internal/entity"
)

func (h *exclusionHarness) coverage(tok string) (coverageResponse, string) {
	h.t.Helper()
	code, raw := h.do(tok, "GET", "/api/v1/coverage", nil)
	if code != http.StatusOK {
		h.t.Fatalf("GET /api/v1/coverage → %d %s", code, raw)
	}
	var out coverageResponse
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		h.t.Fatal(err)
	}
	return out, raw
}

// The sources screen reads each collector's recent cycles from the
// coverage report: the last good read, the range of counts, the failures,
// and whether the collector is flapping (2.0 U6).
func TestCoverageSourceHistory(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	for _, s := range []entity.CollectorSample{
		{Collector: "unifi", At: now.Add(-72 * time.Hour), Count: 3}, // outside the window
		{Collector: "unifi", At: now.Add(-3 * time.Hour), Count: 48},
		{Collector: "unifi", At: now.Add(-2 * time.Hour), Count: 51},
		{Collector: "unifi", At: now.Add(-time.Hour), Count: 44},
		{Collector: "unifi", At: now.Add(-30 * time.Minute), Count: -1},
		{Collector: "dns", At: now.Add(-time.Hour), Count: -1},
	} {
		if err := h.st.AppendCollectorSample(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.st.AppendEvents(ctx, []entity.Event{
		{At: now.Add(-50 * time.Minute), Kind: eventCollectorFlapping, Target: "dns", Message: "flapping"},
		{At: now.Add(-40 * time.Minute), Kind: eventCollectorFlapping, Target: "unifi", Message: "flapping"},
		{At: now.Add(-20 * time.Minute), Kind: eventCollectorSteady, Target: "dns", Message: "steady"},
	}); err != nil {
		t.Fatal(err)
	}

	rep, raw := h.coverage(h.viewer)
	if !strings.Contains(raw, `"running":[]`) || !strings.Contains(raw, `"history":[`) {
		t.Errorf("running and history must be arrays: %s", raw)
	}
	by := map[string]sourceHistory{}
	for _, s := range rep.History {
		by[s.Name] = s
	}
	u := by["unifi"]
	if u.Reads != 3 || u.Failed != 1 || u.Min != 44 || u.Max != 51 {
		t.Errorf("unifi history %+v, want 3 reads between 44 and 51 and 1 failure", u)
	}
	if u.LastGoodAt == nil || !u.LastGoodAt.Equal(now.Add(-time.Hour)) || u.LastGoodCount != 44 {
		t.Errorf("unifi last good read %v (%d), want an hour ago with 44", u.LastGoodAt, u.LastGoodCount)
	}
	if !u.Flapping || u.FlappingSince == nil {
		t.Errorf("unifi should be flapping: %+v", u)
	}
	d := by["dns"]
	if d.LastGoodAt != nil || d.Reads != 0 || d.Failed != 1 {
		t.Errorf("dns history %+v, want one failure and no good read", d)
	}
	if d.Flapping {
		t.Error("dns is steady again and should not be flapping")
	}
}

// A viewer is not shown, among what the install cannot see, an exclusion
// that names a hidden device, and the count of single devices excluded
// from probing leaves those out (2.0 B1, U5, U6).
func TestCoverageCannotSeeHidesHiddenExclusionsFromViewers(t *testing.T) {
	h := newExclusionHarness(t)
	for _, ex := range []map[string]any{
		{"target": exMACb, "reach": "hidden", "reason": "bench unit"},
		{"target": exIPb, "reach": "no-probe", "reason": "names the hidden device's address"},
		{"target": exIPa, "reach": "no-probe", "reason": "fragile"},
		{"target": "198.51.100.0/24", "reach": "hidden", "reason": "lab bench range"},
		{"target": "203.0.113.0/24", "reach": "no-probe", "reason": "partner network"},
	} {
		if code, out := h.create(h.operator, ex); code != http.StatusCreated {
			t.Fatalf("create %v → %d %+v", ex["target"], code, out)
		}
	}
	excluded := func(rep coverageResponse) (ranges []string, single string) {
		for _, b := range rep.CannotSee {
			if b.ID != coverage.BlindExcluded {
				continue
			}
			if b.Subject != "" {
				ranges = append(ranges, b.Subject)
			} else {
				single = b.Reason
			}
		}
		return ranges, single
	}

	op, _ := h.coverage(h.operator)
	ranges, single := excluded(op)
	if len(ranges) != 2 || !strings.HasPrefix(single, "3 devices or addresses are") {
		t.Errorf("operator sees ranges %v and %q, want both ranges and 3 devices", ranges, single)
	}

	view, raw := h.coverage(h.viewer)
	ranges, single = excluded(view)
	if len(ranges) != 1 || ranges[0] != "203.0.113.0/24" {
		t.Errorf("viewer sees ranges %v, want only the visible one", ranges)
	}
	if !strings.HasPrefix(single, "1 device or address is") {
		t.Errorf("viewer's single-device line %q, want 1", single)
	}
	for _, leak := range []string{exMACb, exIPb, "bench unit", "198.51.100.0", "lab bench"} {
		if strings.Contains(raw, leak) {
			t.Errorf("viewer's coverage mentions %q: %s", leak, raw)
		}
	}
}
