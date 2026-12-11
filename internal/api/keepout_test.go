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

// Tests for 2.0 U5: what each exclusion covers, changing an exclusion, and
// accepted findings. Data is synthetic (RFC 5737, RFC 7042).

func byTarget(rows []exclusionView) map[string]exclusionView {
	out := map[string]exclusionView{}
	for _, v := range rows {
		out[v.Target] = v
	}
	return out
}

func TestExclusionListSaysWhatEachCovers(t *testing.T) {
	h := newExclusionHarness(t)
	if code, _ := h.create(h.operator, map[string]any{"target": exMACa, "reach": "no-probe", "reason": "fragile"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	code, made := h.create(h.operator, map[string]any{"target": "192.0.2.0/24", "reach": "no-alert"})
	if code != http.StatusCreated || made.CoversCount != 2 {
		t.Fatalf("create range → %d, covers %d, want 2 in the reply", code, made.CoversCount)
	}
	// A suggestion awaiting approval says what it would cover.
	sug, _ := h.st.AddExclusion(context.Background(), entity.Exclusion{Target: exIPb, Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginSuggested, CreatedAt: time.Now()})
	// And an expired one covers nothing.
	past := time.Now().Add(-time.Hour)
	if _, err := h.st.AddExclusion(context.Background(), entity.Exclusion{Target: exIPa, Kind: entity.TargetIP, Reach: entity.ReachHidden, Origin: entity.OriginOperator, CreatedAt: past.Add(-time.Hour), ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	h.do(h.operator, "PATCH", "/api/v1/exclusions/"+itoa(made.ID), map[string]any{"reason": "lab range"}) // reloads the registry

	got := byTarget(h.list(h.operator))
	mac := got[exMACa]
	if mac.CoversCount != 1 || len(mac.Covers) != 1 || mac.Covers[0].StableID != "mac:"+exMACa || mac.Covers[0].IP != exIPa {
		t.Errorf("MAC exclusion covers %+v (%d), want the one device at %s", mac.Covers, mac.CoversCount, exIPa)
	}
	if r := got["192.0.2.0/24"]; r.CoversCount != 2 || r.Reason != "lab range" {
		t.Errorf("range: covers %d, reason %q", r.CoversCount, r.Reason)
	}
	if p := got[exIPb]; p.ID != sug || p.State != "pending" || p.CoversCount != 1 || p.Covers[0].StableID != "mac:"+exMACb {
		t.Errorf("pending suggestion: %+v", p)
	}
	if x := got[exIPa]; x.State != "expired" || x.CoversCount != 0 || len(x.Covers) != 0 {
		t.Errorf("expired exclusion: state %s covers %d", x.State, x.CoversCount)
	}
}

// A viewer is shown no exclusion that names a hidden device, and a range's
// coverage does not count one (2.0 B1, U5).
func TestViewerSeesNoExclusionNamingAHiddenDevice(t *testing.T) {
	h := newExclusionHarness(t)
	for _, ex := range []map[string]any{
		{"target": exMACb, "reach": "hidden", "reason": "bench unit"},
		{"target": exIPb, "reach": "no-probe", "reason": "names the hidden device's address"},
		{"target": "192.0.2.0/24", "reach": "no-alert", "reason": "whole range"},
	} {
		if code, out := h.create(h.operator, ex); code != http.StatusCreated {
			t.Fatalf("create %v → %d %+v", ex["target"], code, out)
		}
	}
	if code, _ := h.create(h.operator, map[string]any{"target": exMACb, "reach": "no-alert"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	if n := len(h.list(h.operator)); n != 4 {
		t.Errorf("operator sees %d exclusions, want 4", n)
	}
	view := h.list(h.viewer)
	if len(view) != 1 || view[0].Target != "192.0.2.0/24" {
		t.Fatalf("viewer sees %+v, want only the range", view)
	}
	if view[0].CoversCount != 1 || view[0].Covers[0].StableID != "mac:"+exMACa {
		t.Errorf("viewer's range coverage %+v (%d), want only the visible device", view[0].Covers, view[0].CoversCount)
	}
	_, raw := h.do(h.viewer, "GET", "/api/v1/exclusions", nil)
	if strings.Contains(raw, exMACb) || strings.Contains(raw, exIPb) || strings.Contains(raw, "bench unit") {
		t.Errorf("viewer's list mentions the hidden device: %s", raw)
	}
}

func TestUpdateExclusion(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	_, ex := h.create(h.operator, map[string]any{"target": exIPa, "reach": "no-alert", "reason": "noisy"})
	path := "/api/v1/exclusions/" + itoa(ex.ID)
	patch := func(tok string, body map[string]any) (int, exclusionView) {
		t.Helper()
		code, out := h.do(tok, "PATCH", path, body)
		var v exclusionView
		_ = json.Unmarshal([]byte(out), &v)
		return code, v
	}
	ignored := func() bool {
		for _, r := range h.hosts("") {
			if r.StableID == "mac:"+exMACa {
				return r.Ignored
			}
		}
		t.Fatal("host missing")
		return false
	}

	if code, _ := patch(h.viewer, map[string]any{"reason": "x"}); code != http.StatusForbidden {
		t.Errorf("viewer PATCH → %d, want 403", code)
	}
	if code, v := patch(h.operator, map[string]any{"reason": "  noisy printer  ", "expires_in_days": 7}); code != 200 || v.Reason != "noisy printer" || v.ExpiresAt == nil || v.State != "active" {
		t.Errorf("reason and expiry → %d %+v", code, v)
	}
	for _, bad := range []map[string]any{
		{},
		{"expires_in_days": 3, "never_expires": true},
		{"reason": "two\nlines"},
		{"expires_in_days": -1},
		{"expires_at": "2001-01-01T00:00:00Z"},
		{"expires_at": "tomorrow"},
	} {
		if code, _ := patch(h.operator, bad); code != http.StatusBadRequest {
			t.Errorf("PATCH %v → %d, want 400", bad, code)
		}
	}
	if code, v := patch(h.operator, map[string]any{"never_expires": true}); code != 200 || v.ExpiresAt != nil {
		t.Errorf("never_expires → %d %+v", code, v)
	}
	if !ignored() {
		t.Fatal("the exclusion should keep the host out of alerts")
	}
	if code, v := patch(h.operator, map[string]any{"expire_now": true}); code != 200 || v.State != "expired" {
		t.Errorf("expire_now → %d %+v", code, v)
	}
	if ignored() {
		t.Error("an expired exclusion still applies")
	}
	if code, _ := patch(h.operator, map[string]any{"expire_now": true}); code != http.StatusConflict {
		t.Errorf("expiring twice → %d, want 409", code)
	}
	// Renewing it is refused while another exclusion does the same job.
	_, dup := h.create(h.operator, map[string]any{"target": exIPa, "reach": "no-alert"})
	if code, _ := patch(h.operator, map[string]any{"expires_in_days": 30}); code != http.StatusConflict {
		t.Errorf("renewing over a duplicate → %d, want 409", code)
	}
	h.do(h.operator, "DELETE", "/api/v1/exclusions/"+itoa(dup.ID), nil)
	if code, v := patch(h.operator, map[string]any{"expires_in_days": 30}); code != 200 || v.State != "active" || !ignored() {
		t.Errorf("renew → %d %+v", code, v)
	}

	// The controller's exclusions are changed on the controller; a
	// suggestion takes a new reason but no expiry.
	ctl, _ := h.st.AddExclusion(ctx, entity.Exclusion{Target: "192.0.2.77", Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginController, CreatedAt: time.Now()})
	sug, _ := h.st.AddExclusion(ctx, entity.Exclusion{Target: "192.0.2.78", Kind: entity.TargetIP, Reach: entity.ReachNoProbe, Origin: entity.OriginSuggested, CreatedAt: time.Now()})
	if code, _ := h.do(h.operator, "PATCH", "/api/v1/exclusions/"+itoa(ctl), map[string]any{"reason": "x"}); code != http.StatusConflict {
		t.Errorf("PATCH controller exclusion → %d, want 409", code)
	}
	if code, _ := h.do(h.operator, "PATCH", "/api/v1/exclusions/"+itoa(sug), map[string]any{"expires_in_days": 3}); code != http.StatusConflict {
		t.Errorf("expiry on a suggestion → %d, want 409", code)
	}
	if code, _ := h.do(h.operator, "PATCH", "/api/v1/exclusions/"+itoa(sug), map[string]any{"reason": "looks like a decoy"}); code != 200 {
		t.Errorf("reason on a suggestion → %d", code)
	}
	if code, _ := h.do(h.operator, "PATCH", "/api/v1/exclusions/999999", map[string]any{"reason": "x"}); code != http.StatusNotFound {
		t.Errorf("unknown id → %d", code)
	}

	entries, _ := h.accounts.ListAudit(ctx, 100)
	updates := 0
	for _, e := range entries {
		if e.Action == "exclusion.update" {
			updates++
		}
	}
	if updates != 5 {
		t.Errorf("%d exclusion.update audit rows, want 5 (refusals unaudited)", updates)
	}
}

func TestExclusionPatchIsCSRFGuarded(t *testing.T) {
	ts := authServer(t)
	admin := loginClient(t, ts.URL, "admin", "adminpass1")
	req, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/exclusions/1", strings.NewReader(`{"expire_now":true}`))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Origin", "http://evil.example")
	r, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin PATCH → %d, want 403", r.StatusCode)
	}
}

func TestAcceptedFindings(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	// Telnet open on both devices, so each has a finding to accept.
	for _, ip := range []string{exIPa, exIPb} {
		h.record(ip, observation.AttrOpenPort, "tcp/23")
	}
	h.rebuild()
	accept := func(tok, sid string) int {
		code, _ := h.do(tok, "POST", "/api/v1/security/suppress", map[string]any{"stable_id": sid, "proto": "tcp", "port": 23, "note": "lab console", "expires_in_days": 30})
		return code
	}
	if accept(h.viewer, "mac:"+exMACa) != http.StatusForbidden {
		t.Error("a viewer accepted a finding")
	}
	for _, sid := range []string{"mac:" + exMACa, "mac:" + exMACb} {
		if code := accept(h.operator, sid); code != 200 {
			t.Fatalf("operator accept %s → %d", sid, code)
		}
	}
	// One for a device no longer in the inventory, and one that expired.
	_ = h.st.SetSecuritySuppression(ctx, entity.SecuritySuppression{StableID: "mac:00:00:5e:00:53:99", Proto: "tcp", Port: 21, Note: "gone", SuppressedAt: time.Now()})
	old := time.Now().Add(-time.Hour)
	_ = h.st.SetSecuritySuppression(ctx, entity.SecuritySuppression{StableID: "mac:" + exMACa, Proto: "tcp", Port: 3389, SuppressedAt: old, ExpiresAt: &old})

	list := func(tok string) []acceptedFinding {
		t.Helper()
		code, out := h.do(tok, "GET", "/api/v1/security/accepted", nil)
		if code != 200 {
			t.Fatalf("accepted → %d %s", code, out)
		}
		var v []acceptedFinding
		_ = json.Unmarshal([]byte(out), &v)
		return v
	}
	ops := list(h.operator)
	if len(ops) != 3 {
		t.Fatalf("operator sees %d accepted findings, want 3: %+v", len(ops), ops)
	}
	for _, a := range ops {
		switch a.StableID {
		case "mac:" + exMACa:
			if a.Finding == nil || a.Finding.Port != 23 || a.Note != "lab console" || a.AcceptedBy != "token:t-operator" || a.ExpiresAt == nil || a.IP != exIPa {
				t.Errorf("accepted finding %+v", a)
			}
		case "mac:00:00:5e:00:53:99":
			if a.Host != "" || a.Finding != nil {
				t.Errorf("a gone device's acceptance: %+v", a)
			}
		}
	}
	if d := getHost(t, h, "mac:"+exMACa); d.SecAccepted != 1 || d.SecFindings != 0 {
		t.Errorf("host detail: %d accepted, %d open, want 1 and 0", d.SecAccepted, d.SecFindings)
	}

	// Hide one device: a viewer no longer learns of its acceptance, nor of
	// the one about a device it cannot see.
	if code, _ := h.create(h.operator, map[string]any{"target": exMACb, "reach": "hidden"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	if v := list(h.viewer); len(v) != 1 || v[0].StableID != "mac:"+exMACa {
		t.Errorf("viewer sees %+v, want only the visible device's acceptance", v)
	}
	if n := len(list(h.operator)); n != 3 {
		t.Errorf("operator sees %d after hiding, want 3", n)
	}

	// Un-accepting brings the finding back.
	if code, _ := h.do(h.operator, "POST", "/api/v1/security/unsuppress", map[string]any{"stable_id": "mac:" + exMACa, "proto": "tcp", "port": 23}); code != 200 {
		t.Fatal(code)
	}
	if d := getHost(t, h, "mac:"+exMACa); d.SecAccepted != 0 || d.SecFindings != 1 {
		t.Errorf("after un-accept: %d accepted, %d open", d.SecAccepted, d.SecFindings)
	}
}

func getHost(t *testing.T, h *exclusionHarness, id string) HostDetail {
	t.Helper()
	code, out := h.do(h.operator, "GET", "/api/v1/host?id="+id, nil)
	if code != 200 {
		t.Fatalf("host %s → %d", id, code)
	}
	var d HostDetail
	_ = json.Unmarshal([]byte(out), &d)
	return d
}
