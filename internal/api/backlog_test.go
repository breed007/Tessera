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
	"github.com/breed007/Tessera/internal/reconcile"
)

// 2.0 B1 follow-ups to E2 at the API. Addresses are RFC 5737 and MACs are
// from the RFC 7042 documentation range.

// A MAC exclusion keeps probes off the address its device last held. When
// another device takes that address, it is not probed either, and its host
// says why, naming the exclusion; a rescan refused for it names the
// exclusion too.
func TestLastKnownAddressHostIsMarked(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	code, ex := h.create(h.operator, map[string]any{"target": exMACa, "reach": "hidden", "reason": "fragile"})
	if code != http.StatusCreated {
		t.Fatalf("create → %d", code)
	}
	const newcomer = "00:00:5e:00:53:44"
	sink := observation.NewSink("seed", h.st)
	if _, err := sink.Record(ctx, observation.SourcePassiveARP, observation.SubjectMAC, newcomer, observation.AttrIPBinding, exIPa, 95, observation.At(time.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcile.New(h.st, nil, reconcile.Params{}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}

	code, out := h.do(testToken, "GET", "/api/v1/host?id=mac:"+newcomer, nil)
	if code != 200 {
		t.Fatalf("host → %d %s (the newcomer must not be hidden by another device's exclusion)", code, out)
	}
	var d HostDetail
	_ = json.Unmarshal([]byte(out), &d)
	m := d.Host.Exclusion
	if m == nil || m.ID != ex.ID || m.Via != entity.ViaLastKnownAddress || m.Reach != entity.ReachNoProbe {
		t.Fatalf("exclusion mark = %+v, want no-probe via the last-known address of #%d", m, ex.ID)
	}
	if !strings.Contains(m.Reason, exIPa) || !strings.Contains(m.Reason, exMACa) {
		t.Errorf("reason %q does not say which address and which device", m.Reason)
	}
	if d.Host.Ignored {
		t.Error("the newcomer was kept out of review by another device's exclusion")
	}

	code, out = h.do(h.operator, "POST", "/api/v1/host/rescan", map[string]any{"stable_id": "mac:" + newcomer})
	var body struct {
		Error  string `json:"error"`
		ID     int64  `json:"exclusion_id"`
		Target string `json:"exclusion_target"`
	}
	_ = json.Unmarshal([]byte(out), &body)
	if code != http.StatusConflict || body.ID != ex.ID || body.Target != exMACa || !strings.Contains(body.Error, exMACa) {
		t.Errorf("rescan → %d %s, want 409 naming exclusion %d on %s", code, out, ex.ID, exMACa)
	}
}

// A decoy's open ports are bait: they raise no security finding, count
// toward no host's issues and no metric. A real device with the same ports
// still does.
func TestDecoyPortsRaiseNoFindings(t *testing.T) {
	h := newExclusionHarness(t)
	ctx := context.Background()
	const decoyIP, realIP = "198.51.100.60", "198.51.100.61"
	sink := observation.NewSink("seed", h.st)
	at := time.Now().Add(-time.Minute)
	rec := func(src observation.Source, ip string, attr observation.Attribute, v string) {
		t.Helper()
		if _, err := sink.Record(ctx, src, observation.SubjectIPv4, ip, attr, v, 90, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceUniFi, decoyIP, observation.AttrDeviceClass, "decoy")
	for _, ip := range []string{decoyIP, realIP} {
		rec(observation.SourceActiveTCP, ip, observation.AttrOpenPort, "tcp/23")
		rec(observation.SourceActiveTCP, ip, observation.AttrOpenPort, "tcp/445")
	}
	if _, err := reconcile.New(h.st, nil, reconcile.Params{}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	code, out := h.do(testToken, "GET", "/api/v1/security", nil)
	if code != 200 {
		t.Fatalf("security → %d %s", code, out)
	}
	var v SecurityView
	_ = json.Unmarshal([]byte(out), &v)
	var real int
	for _, f := range v.Findings {
		if f.IP == decoyIP {
			t.Errorf("finding on the decoy: %+v", f)
		}
		if f.IP == realIP {
			real++
		}
	}
	if real == 0 {
		t.Error("the real device's findings went too")
	}
	code, out = h.do(testToken, "GET", "/api/v1/host?id=ip:"+decoyIP, nil)
	var d HostDetail
	_ = json.Unmarshal([]byte(out), &d)
	if code != 200 || d.Host.DeviceClass != "decoy" || d.SecFindings != 0 {
		t.Errorf("decoy host → %d class %q findings %d, want a decoy with none", code, d.Host.DeviceClass, d.SecFindings)
	}
}

// A subnet rescan refused because every address is excluded names the
// exclusion that blocked it.
func TestSubnetRescanConflictNamesTheExclusion(t *testing.T) {
	h := newExclusionHarness(t)
	const cidr = "198.51.100.16/28"
	if code, out := h.do(h.operator, "POST", "/api/v1/subnet/create", map[string]any{"cidr": cidr, "name": "Bench"}); code != 200 {
		t.Fatalf("create subnet → %d %s", code, out)
	}
	code, ex := h.create(h.operator, map[string]any{"target": cidr, "reach": "no-probe", "reason": "lab rack"})
	if code != http.StatusCreated {
		t.Fatalf("create exclusion → %d", code)
	}
	snap, err := h.st.LoadEntities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	for _, s := range snap.Subnets {
		if s.CIDR == cidr {
			id = s.ID
		}
	}
	code, out := h.do(h.operator, "POST", "/api/v1/subnet/rescan", map[string]any{"subnet_id": id})
	var body struct {
		ID     int64  `json:"exclusion_id"`
		Target string `json:"exclusion_target"`
	}
	_ = json.Unmarshal([]byte(out), &body)
	if code != http.StatusConflict || body.ID != ex.ID || body.Target != cidr || !strings.Contains(out, "lab rack") {
		t.Errorf("subnet rescan → %d %s, want 409 naming exclusion %d on %s", code, out, ex.ID, cidr)
	}
}
