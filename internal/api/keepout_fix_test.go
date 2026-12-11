package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// U5 fix round 1. Data is synthetic (RFC 5737, RFC 7042, made-up names).

var changeReads = []string{
	"/api/v1/events?limit=200",
	"/api/v1/events/summary?since=24h",
	"/api/v1/events/summary?since=24h&group=kept_out",
}

// A viewer learns nothing about a hidden device from the change history: no
// exclusion event or expiry naming its MAC, address or host name, whatever
// that exclusion's own reach, before or after it is ended (Wes U5).
func TestViewerChangeHistoryNamesNoHiddenDevice(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	if code, out := h.do(h.operator, "POST", "/api/v1/host/annotate", map[string]any{"stable_id": "mac:" + exMACb, "display_name": "benchbox"}); code != 200 {
		t.Fatal(code, out)
	}
	if code, _ := h.create(h.operator, map[string]any{"target": exMACb, "reach": "hidden", "reason": "bench"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	_, np := h.create(h.operator, map[string]any{"target": exMACb, "reach": "no-probe", "reason": "zzmacreason"})
	_, na := h.create(h.operator, map[string]any{"target": exIPb, "reach": "no-alert", "reason": "zzipreason"})
	// Host names written straight to the store, so no lookup leaves the test:
	// one that is the hidden device's name and never resolved, and one that
	// last resolved to its address.
	byName, _ := h.st.AddExclusion(ctx, entity.Exclusion{Target: "benchbox.example.net", Kind: entity.TargetFQDN, Reach: entity.ReachNoProbe, Reason: "zznamereason", Origin: entity.OriginOperator, CreatedAt: time.Now()})
	byAddr, _ := h.st.AddExclusion(ctx, entity.Exclusion{Target: "lab-a.example.net", Kind: entity.TargetFQDN, Reach: entity.ReachNoProbe, Reason: "zzaddrreason", Origin: entity.OriginOperator, CreatedAt: time.Now()})
	if err := h.st.SetExclusionResolved(ctx, byAddr, []string{exIPb}, time.Now()); err != nil {
		t.Fatal(err)
	}
	// A visible device's exclusion stays in the viewer's history.
	if code, _ := h.create(h.operator, map[string]any{"target": exIPa, "reach": "no-probe", "reason": "zzvisible"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	secret := []string{exMACb, exIPb, "benchbox", "lab-a.example.net", "zzmacreason", "zzipreason", "zznamereason", "zzaddrreason", "bench"}
	check := func(when string) {
		t.Helper()
		for _, p := range changeReads {
			code, raw := h.do(h.viewer, "GET", p, nil)
			if code != 200 {
				t.Fatalf("%s viewer %s → %d", when, p, code)
			}
			for _, s := range secret {
				if strings.Contains(raw, s) {
					t.Errorf("%s: viewer %s mentions %q", when, p, s)
				}
			}
			if !strings.Contains(raw, "zzvisible") && !strings.Contains(p, "events?") {
				t.Errorf("%s: viewer %s lost the visible device's exclusion", when, p)
			}
		}
		_, ex := h.do(h.viewer, "GET", "/api/v1/exclusions", nil)
		for _, s := range secret {
			if strings.Contains(ex, s) {
				t.Errorf("%s: viewer /exclusions mentions %q", when, s)
			}
		}
	}
	check("before ending")
	for _, id := range []int64{np.ID, na.ID, byName, byAddr} {
		if code, out := h.do(h.operator, "PATCH", "/api/v1/exclusions/"+itoa(id), map[string]any{"expire_now": true}); code != 200 {
			t.Fatal(code, out)
		}
	}
	check("after ending")
	// An operator still sees all of it.
	_, raw := h.do(h.operator, "GET", "/api/v1/events/summary?since=24h&group=kept_out", nil)
	for _, s := range []string{exMACb, exIPb, "benchbox.example.net"} {
		if !strings.Contains(raw, s) {
			t.Errorf("operator's kept_out lacks %q", s)
		}
	}
}

// Ending early and renewing are recorded once each, and an exclusion ended
// early is not reported a second time as an expiry.
func TestEndAndRenewAreRecorded(t *testing.T) {
	h := newExclusionHarness(t)
	_, ex := h.create(h.operator, map[string]any{"target": exIPa, "reach": "no-probe", "reason": "fragile"})
	path := "/api/v1/exclusions/" + itoa(ex.ID)
	if code, _ := h.do(h.operator, "PATCH", path, map[string]any{"expire_now": true}); code != 200 {
		t.Fatal(code)
	}
	if code, _ := h.do(h.operator, "PATCH", path, map[string]any{"reason": "still fragile"}); code != 200 {
		t.Fatal(code)
	}
	if code, _ := h.do(h.operator, "PATCH", path, map[string]any{"expires_in_days": 7}); code != 200 {
		t.Fatal(code)
	}
	evs, err := h.st.ListEvents(context.Background(), entity.EventFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, e := range evs {
		kinds[e.Kind]++
	}
	if kinds[entity.EventExclusionEnded] != 1 || kinds[entity.EventExclusionRenewed] != 1 || kinds[entity.EventExclusionAdded] != 1 {
		t.Errorf("events = %v, want one added, one ended and one renewed (a reason edit records nothing)", kinds)
	}
	// End it again: the summary shows the end once, not also as an expiry.
	h.do(h.operator, "PATCH", path, map[string]any{"expire_now": true})
	_, raw := h.do(h.operator, "GET", "/api/v1/events/summary?since=24h", nil)
	var sum struct {
		Groups []struct {
			Group string         `json:"group"`
			Kinds map[string]int `json:"kinds"`
		} `json:"groups"`
	}
	_ = json.Unmarshal([]byte(raw), &sum)
	for _, g := range sum.Groups {
		if g.Group == "kept_out" && (g.Kinds[entity.EventExclusionEnded] != 2 || g.Kinds[eventExclusionExpired] != 0 || g.Kinds[entity.EventExclusionRenewed] != 1) {
			t.Errorf("kept_out kinds = %v, want 2 ended, 1 renewed, no expiry", g.Kinds)
		}
	}
}

// Renewing a very wide range takes the same confirmation as creating one.
// The whole IPv4 space stands in for a wide range, as in the E2 tests.
func TestRenewingABroadRangeNeedsConfirmation(t *testing.T) {
	h := newExclusionHarness(t)
	_, ex := h.create(h.operator, map[string]any{"target": "0.0.0.0/0", "reach": "no-alert", "confirm_broad": true})
	path := "/api/v1/exclusions/" + itoa(ex.ID)
	if code, out := h.do(h.operator, "PATCH", path, map[string]any{"expire_now": true}); code != 200 {
		t.Fatal(code, out)
	}
	if code, out := h.do(h.operator, "PATCH", path, map[string]any{"never_expires": true}); code != http.StatusBadRequest || !strings.Contains(out, "confirm_broad set to renew") {
		t.Errorf("unconfirmed renew → %d %s, want 400 naming confirm_broad", code, out)
	}
	if code, out := h.do(h.operator, "PATCH", path, map[string]any{"never_expires": true, "confirm_broad": true}); code != 200 {
		t.Errorf("confirmed renew → %d %s", code, out)
	}
}

// An acceptance on a device under a no-alert exclusion still names the
// finding it hides, as the device page counts it.
func TestAcceptedFindingOnANoAlertDevice(t *testing.T) {
	h := newExclusionHarness(t)
	h.record(exIPa, observation.AttrOpenPort, "tcp/23")
	h.rebuild()
	if code, _ := h.do(h.operator, "POST", "/api/v1/security/suppress", map[string]any{"stable_id": "mac:" + exMACa, "proto": "tcp", "port": 23, "note": "lab console"}); code != 200 {
		t.Fatal(code)
	}
	if code, _ := h.create(h.operator, map[string]any{"target": exMACa, "reach": "no-alert"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	_, out := h.do(h.operator, "GET", "/api/v1/security/accepted", nil)
	var acc []acceptedFinding
	_ = json.Unmarshal([]byte(out), &acc)
	if len(acc) != 1 || acc[0].Finding == nil || acc[0].Finding.Port != 23 {
		t.Errorf("accepted = %s, want the telnet finding present", out)
	}
	if d := getHost(t, h, "mac:"+exMACa); d.SecAccepted != 1 {
		t.Errorf("device page counts %d accepted", d.SecAccepted)
	}
	// The open list is unchanged: a no-alert device has no open findings.
	_, sec := h.do(h.operator, "GET", "/api/v1/security", nil)
	var view SecurityView
	_ = json.Unmarshal([]byte(sec), &view)
	if len(view.Findings) != 0 {
		t.Errorf("a no-alert device now has open findings: %+v", view.Findings)
	}
}
