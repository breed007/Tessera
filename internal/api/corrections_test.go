package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/fixture"
	"github.com/breed007/Tessera/internal/observation"
)

// overrideBoth has the controller call both harness devices cameras, then an
// operator corrects each through the annotate endpoint.
func overrideBoth(t *testing.T, h *exclusionHarness) {
	t.Helper()
	sink := observation.NewSink("seed", h.st)
	for _, mac := range []string{exMACa, exMACb} {
		if _, err := sink.Record(context.Background(), observation.SourceUniFi, observation.SubjectMAC, mac,
			observation.AttrDeviceClass, "camera", 85, observation.At(time.Now().Add(-time.Minute))); err != nil {
			t.Fatal(err)
		}
		body := map[string]any{"stable_id": "mac:" + mac, "device_class": "printer", "model": "Gadget 2"}
		if code, out := h.do(h.operator, "POST", "/api/host/annotate", body); code != http.StatusOK {
			t.Fatalf("annotate → %d %s", code, out)
		}
	}
}

func TestCorrectionsEndpoint(t *testing.T) {
	h := newExclusionHarness(t)
	overrideBoth(t, h)

	code, out := h.do(h.viewer, "GET", "/api/v1/corrections", nil)
	if code != http.StatusOK {
		t.Fatalf("viewer GET corrections → %d %s", code, out)
	}
	var resp correctionsResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatal(err)
	}
	// The model was a gap the operator filled; only the class was overridden.
	if resp.Overrides != 2 || len(resp.Hosts) != 2 {
		t.Fatalf("corrections = %+v, want one override on each of two hosts", resp)
	}
	d := resp.Hosts[0].Overrides[0]
	if d.Attribute != "device_class" || d.Manual != "printer" || d.Value != "camera" || d.Source != "unifi" {
		t.Errorf("override = %+v", d)
	}
	if len(resp.Rules) != 1 || resp.Rules[0].Source != "unifi" || resp.Rules[0].Rule != "" ||
		resp.Rules[0].Overrides != 2 || resp.Rules[0].Hosts != 2 {
		t.Errorf("rules = %+v, want the controller's verdict overridden twice", resp.Rules)
	}

	// Read-only: a write method is not routed.
	if code, _ := h.do(h.operator, "POST", "/api/v1/corrections", map[string]any{}); code == http.StatusOK {
		t.Errorf("POST corrections → %d, want it refused", code)
	}
}

// A hidden device is never shown to a viewer, not in the list, not by id,
// not with include_hidden, and not as a report. An operator still reaches it.
func TestCorrectionsHideHiddenHostsFromViewers(t *testing.T) {
	h := newExclusionHarness(t)
	overrideBoth(t, h)
	if code, _ := h.create(h.operator, map[string]any{"target": exMACb, "reach": "hidden", "reason": "lab bench"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	hiddenID := "mac:" + exMACb
	for _, path := range []string{
		"/api/v1/corrections",
		"/api/v1/corrections?include_hidden=true",
		"/api/v1/corrections?id=" + hiddenID,
		"/api/v1/corrections?id=" + hiddenID + "&include_hidden=1",
	} {
		_, out := h.do(h.viewer, "GET", path, nil)
		if strings.Contains(out, exMACb) {
			t.Errorf("viewer %s shows the hidden host: %s", path, out)
		}
	}
	if code, _ := h.do(h.viewer, "GET", "/api/v1/corrections/report?id="+hiddenID, nil); code != http.StatusNotFound {
		t.Errorf("viewer report on a hidden host → %d, want 404", code)
	}
	if _, out := h.do(h.operator, "GET", "/api/v1/corrections", nil); strings.Contains(out, exMACb) {
		t.Errorf("operator list shows the hidden host without include_hidden: %s", out)
	}
	if _, out := h.do(h.operator, "GET", "/api/v1/corrections?include_hidden=true", nil); !strings.Contains(out, exMACb) {
		t.Errorf("operator include_hidden lacks the hidden host: %s", out)
	}
	if code, _ := h.do(h.operator, "GET", "/api/v1/corrections/report?id="+hiddenID, nil); code != http.StatusOK {
		t.Errorf("operator report on a hidden host → %d, want 200", code)
	}
}

// A banner on one device quoting another's hostname is redacted in the
// first device's report: the endpoint hands the redactor every name it knows.
func TestCorrectionReportRemovesNeighborNames(t *testing.T) {
	h := newExclusionHarness(t)
	sink := observation.NewSink("seed", h.st)
	at := observation.At(time.Now().Add(-2 * time.Minute))
	if _, err := sink.Record(context.Background(), observation.SourcePassiveDHCP, observation.SubjectMAC, exMACb,
		observation.AttrHostname, "quillon-nas", 80, at); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Record(context.Background(), observation.SourceActiveTCP, observation.SubjectIPv4, exIPa,
		observation.AttrServiceBanner, "tcp/22|backup target quillon-nas", 75, at); err != nil {
		t.Fatal(err)
	}
	overrideBoth(t, h)
	code, out := h.do(h.viewer, "GET", "/api/v1/corrections/report?id=mac:"+exMACa, nil)
	if code != http.StatusOK || !strings.Contains(out, "backup target host-") || strings.Contains(out, "quillon") {
		t.Errorf("report → %d, want the neighbor's name redacted: %s", code, out)
	}
}

func TestMergesForFollowsChains(t *testing.T) {
	host := entity.Host{StableID: "mac:00:00:5e:00:53:01"}
	got := mergesFor(host, []string{"00:00:5e:00:53:01", "192.0.2.10"}, []entity.HostMerge{
		{Secondary: "ip:192.0.2.30", Primary: "ip:192.0.2.20"}, // chained through the next one
		{Secondary: "ip:192.0.2.20", Primary: "ip:192.0.2.10"},
		{Secondary: "ip:192.0.2.40", Primary: "mac:00:00:5e:00:53:02"}, // another host's
	})
	if len(got) != 2 || got[0].Secondary != "ip:192.0.2.20" || got[1].Secondary != "ip:192.0.2.30" {
		t.Errorf("merges = %+v, want the two that fold into the host", got)
	}
}

func TestCorrectionReportEndpoint(t *testing.T) {
	h := newExclusionHarness(t)
	overrideBoth(t, h)
	id := "mac:" + exMACa

	code, out := h.do(h.viewer, "GET", "/api/v1/corrections/report?id="+id, nil)
	if code != http.StatusOK {
		t.Fatalf("report → %d %s", code, out)
	}
	for _, bad := range []string{exMACa, exIPa, "53:01"} {
		if strings.Contains(out, bad) {
			t.Errorf("report leaks %q", bad)
		}
	}
	var rep fixture.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Name != "correction-printer" || !rep.Fixture.Redacted || rep.Fixture.Expect.Hosts[0]["device_class"] != "printer" {
		t.Errorf("report = %+v", rep)
	}

	req, _ := http.NewRequest("GET", h.url+"/api/v1/corrections/report?id="+id+"&download=fixture", nil)
	req.Header.Set("Authorization", "Bearer "+h.viewer)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cd := resp.Header.Get("Content-Disposition"); cd != `attachment; filename="correction-printer.json"` {
		t.Errorf("fixture download disposition = %q", cd)
	}
	if code, out := h.do(h.viewer, "GET", "/api/v1/corrections/report?id="+id+"&download=issue", nil); code != 200 ||
		!strings.HasPrefix(out, "### Tessera identified a device") {
		t.Errorf("issue download → %d %q", code, out)
	}

	for path, want := range map[string]int{
		"/api/v1/corrections/report":                                   http.StatusBadRequest,
		"/api/v1/corrections/report?id=mac:00:00:5e:00:53:99":          http.StatusNotFound,
		"/api/v1/corrections/report?id=" + id + "&download=everything": http.StatusBadRequest,
	} {
		if code, _ := h.do(h.viewer, "GET", path, nil); code != want {
			t.Errorf("%s → %d, want %d", path, code, want)
		}
	}
}

// Clearing a hand-set value hands it back to the sources, so the verdict it
// displaced is no longer a disagreement and leaves the list.
func TestClearDropsTheDisplacedVerdict(t *testing.T) {
	r := newClearRig(t)
	const mac = "00:00:5e:00:53:7c"
	id := "mac:" + mac
	r.rec(0, observation.SourceUniFi, observation.SubjectMAC, mac, observation.AttrDeviceClass, "camera", 85)
	r.refresh()
	r.annotate(map[string]any{"stable_id": id, "device_class": "printer"})
	count := func() int {
		return len(getJSON[correctionsResponse](t, r.ts.URL+"/api/v1/corrections?id="+id).Hosts)
	}
	if n := count(); n != 1 {
		t.Fatalf("before the clear: %d hosts with corrections, want 1", n)
	}
	r.annotate(map[string]any{"stable_id": id, "clear": []string{"device_class"}})
	if n := count(); n != 0 {
		t.Errorf("after the clear: %d hosts with corrections, want 0", n)
	}
}
