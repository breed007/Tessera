package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
)

const (
	mapNet    = "192.0.2.0/24"
	mapDecoy  = "192.0.2.77"
	mapOldMAC = "00:00:5e:00:53:30"
	mapOldIP  = "192.0.2.30"
)

// newMapHarness is the exclusion harness (two hosts on 192.0.2.0/24, an
// operator and a viewer token) with the network declared, one host classed by
// two disagreeing sources, and a controller-declared honeypot.
func newMapHarness(t *testing.T) *exclusionHarness {
	t.Helper()
	h := newExclusionHarness(t)
	ctx := context.Background()
	t0 := time.Now().Add(-time.Minute)
	sink := observation.NewSink("seed", h.st)
	rec := func(src observation.Source, st observation.SubjectType, subj string, a observation.Attribute, v string, c int) {
		if _, err := sink.Record(ctx, src, st, subj, a, v, c, observation.At(t0)); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceUniFi, observation.SubjectMAC, exMACa, observation.AttrDeviceClass, "smart speaker", 75)
	rec(observation.SourceFingerbank, observation.SubjectMAC, exMACa, observation.AttrDeviceClass, "smart display", 80)
	// Host b's sources disagree about its name: a disagreement, not a chip.
	rec(observation.SourcePassiveMDNS, observation.SubjectMAC, exMACb, observation.AttrHostname, "bench-a", 80)
	rec(observation.SourcePassiveDHCP, observation.SubjectMAC, exMACb, observation.AttrHostname, "bench-b", 80)
	rec(observation.SourceUniFi, observation.SubjectIPv4, mapDecoy, observation.AttrDeviceClass, deviceclass.Decoy, 95)
	rec(observation.SourceUniFi, observation.SubjectIPv4, mapDecoy, observation.AttrModel, "Gateway honeypot", 90)
	rec(observation.SourceUniFi, observation.SubjectIPv4, mapDecoy, observation.AttrLiveness, "up", 90)
	// A device that has been on the network for a month, never marked
	// expected: in use, but not new.
	rec(observation.SourcePassiveARP, observation.SubjectMAC, mapOldMAC, observation.AttrIPBinding, mapOldIP, 95)
	if _, err := sink.Record(ctx, observation.SourcePassiveARP, observation.SubjectMAC, mapOldMAC, observation.AttrIPBinding, mapOldIP, 95, observation.At(t0.Add(-30*24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.AddExclusion(ctx, entity.Exclusion{Target: mapDecoy, Kind: entity.TargetIP,
		Reach: entity.ReachNoProbe, Origin: entity.OriginController, CreatedAt: t0, CreatedBy: "controller:unifi"}); err != nil {
		t.Fatal(err)
	}
	if _, err := reconcile.New(h.st, nil, reconcile.Params{}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	// Creating the network reconciles, and an exclusion change reloads the
	// server's registry, which picks up the controller row added above.
	if code, out := h.do(h.operator, "POST", "/api/v1/subnet/create", map[string]any{"cidr": mapNet, "name": "Lab"}); code != 200 {
		t.Fatalf("create subnet → %d %s", code, out)
	}
	if code, _ := h.create(h.operator, map[string]any{"target": "192.0.2.200/30", "reach": "no-probe", "reason": "bench"}); code != http.StatusCreated {
		t.Fatalf("create exclusion → %d", code)
	}
	return h
}

func (h *exclusionHarness) subnetMap(tok, path string) (int, SubnetMap, string) {
	h.t.Helper()
	code, body := h.do(tok, "GET", path, nil)
	var m SubnetMap
	if code == 200 {
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			h.t.Fatalf("%s: %v", path, err)
		}
	}
	return code, m, body
}

func (h *exclusionHarness) hostsAs(tok, query string) []HostRow {
	h.t.Helper()
	code, out := h.do(tok, "GET", "/api/v1/hosts"+query, nil)
	if code != 200 {
		h.t.Fatalf("hosts → %d", code)
	}
	var rows []HostRow
	_ = json.Unmarshal([]byte(out), &rows)
	return rows
}

func entryAt(m SubnetMap, ip string) MapEntry {
	for _, e := range m.Entries {
		if e.IP == ip {
			return e
		}
	}
	return MapEntry{}
}

func TestSubnetMapOneBed(t *testing.T) {
	h := newMapHarness(t)
	// The slash may be escaped or literal, under /api and /api/v1, and any
	// role that can read can read the map.
	var m SubnetMap
	for _, tc := range []struct{ tok, path string }{
		{h.viewer, "/api/v1/subnet/192.0.2.0%2F24/map"},
		{h.viewer, "/api/v1/subnet/192.0.2.0/24/map"},
		{h.operator, "/api/subnet/192.0.2.0%2f24/map"},
		{testToken, "/api/subnet/192.0.2.0/24/map"},
	} {
		code, got, body := h.subnetMap(tc.tok, tc.path)
		if code != 200 {
			t.Fatalf("%s → %d %s", tc.path, code, body)
		}
		m = got
	}
	if len(m.Entries) != 256 || m.Beds != 1 || m.BedCount != 1 || m.Summary != nil {
		t.Fatalf("entries=%d beds=%d count=%d summary=%v", len(m.Entries), m.Beds, m.BedCount, m.Summary)
	}
	for i, e := range m.Entries {
		if want := "192.0.2." + itoa(int64(i)); e.IP != want {
			t.Fatalf("entry %d is %s, want %s (one per address, in order)", i, e.IP, want)
		}
	}
	if s := m.Entries[0].State; s != "network" {
		t.Errorf(".0 state %q", s)
	}
	if s := m.Entries[255].State; s != "broadcast" {
		t.Errorf(".255 state %q", s)
	}

	a := entryAt(m, exIPa)
	if a.State != "active" || a.StableID != "mac:"+exMACa || a.MAC != exMACa || a.LastSeen == nil {
		t.Errorf("host a = %+v", a)
	}
	if a.Family != string(deviceclass.FamilyOf(a.DeviceClass)) || a.Family == "unknown" {
		t.Errorf("host a family %q for class %q", a.Family, a.DeviceClass)
	}
	// Sources disagree about what host a is, so it chips; about what host b
	// is called, so it is listed as a disagreement and does not chip.
	if !slices.Contains(a.Flags, "conflict") || !slices.Contains(a.Flags, "identity-conflict") || !slices.Contains(a.Flags, "new") {
		t.Errorf("host a flags %v, want conflict, identity-conflict and new", a.Flags)
	}
	if b := entryAt(m, exIPb); b.Family != "unknown" || !slices.Contains(b.Flags, "conflict") || slices.Contains(b.Flags, "identity-conflict") {
		t.Errorf("host b = %+v, want a disagreement without the chip", b)
	}
	if old := entryAt(m, mapOldIP); old.State != "active" || slices.Contains(old.Flags, "new") {
		t.Errorf("a device first seen a month ago = %+v, want in use and not new", old)
	}

	d := entryAt(m, mapDecoy)
	if d.Family != "decoy" || !slices.Equal(d.Flags, []string{"no-probe", "decoy"}) {
		t.Errorf("honeypot = %+v, want the decoy family, kept out of probing", d)
	}
	// A no-probe CIDR marks free addresses too, so the cut shows where the
	// exclusion takes effect before anything is there.
	if f := entryAt(m, "192.0.2.201"); f.State != "free" || !slices.Equal(f.Flags, []string{"no-probe"}) {
		t.Errorf("free excluded address = %+v", f)
	}
	if f := entryAt(m, "192.0.2.99"); f.State != "free" || f.Flags != nil || f.Family != "" {
		t.Errorf("free address = %+v", f)
	}

	c := m.Counts
	if c.Usable != 254 || c.InUse != 4 || c.Free != 250 || c.Conflicts != 2 || c.Identity != 1 || c.KeptOut != 1 || c.New != 2 {
		t.Errorf("counts = %+v", c)
	}
}

func TestIdentityConflict(t *testing.T) {
	for _, tc := range []struct {
		attr, a, b string
		ca, cb     int
		want       bool
	}{
		{"device_class", "unifi", "fingerbank", 30, 30, true},
		{"model", "unifi", "active_mdns", 70, 88, true},
		{string(observation.AttrOUIVendor), "unifi", "passive_arp", 90, 90, true},
		{"os_guess", "active_ntlm", "active_ssh_hostkey", 86, 80, true},
		{"os_guess", "active_tcp", "proxmox", observation.PortOnlyCap, 70, false},
		{"os_guess", "unifi", "active_tcp_behavior", 70, 30, false},
		// Guess-based sources the old source list missed: an OS read from a
		// service type over mDNS, or from a UPnP server string.
		{"os_guess", "passive_mdns", "active_media", 50, 76, false},
		{"os_guess", "active_mdns", "unifi", 50, 70, false},
		{"os_guess", "passive_ssdp", "active_ntlm", 45, 86, false},
		{"hostname", "passive_mdns", "passive_dhcp", 90, 90, false},
	} {
		c := entity.Conflict{Attribute: tc.attr, SourceA: tc.a, SourceB: tc.b, ConfA: tc.ca, ConfB: tc.cb}
		if got := identityConflict(c); got != tc.want {
			t.Errorf("%s %s vs %s: chip %v, want %v", tc.attr, tc.a, tc.b, got, tc.want)
		}
	}
}

// A non-canonical network is answered for its canonical form, and says so.
func TestSubnetMapCanonicalCIDR(t *testing.T) {
	h := newMapHarness(t)
	code, m, body := h.subnetMap(h.viewer, "/api/v1/subnet/192.0.2.5%2F24/map")
	if code != 200 {
		t.Fatalf("→ %d %s", code, body)
	}
	if m.CIDR != mapNet || m.Subnet.CIDR != mapNet || m.Entries[0].IP != "192.0.2.0" {
		t.Errorf("cidr %q subnet %q first %q, want %s", m.CIDR, m.Subnet.CIDR, m.Entries[0].IP, mapNet)
	}
}

// For an operator or admin, a hidden device keeps its address in use and
// gives away nothing else; with include_hidden every role gets what
// /api/v1/hosts gives it. A viewer is told nothing at all, include_hidden or
// not: the address reads as free (2.0 B1).
func TestSubnetMapHidden(t *testing.T) {
	h := newMapHarness(t)
	if code, _ := h.create(h.operator, map[string]any{"target": exMACa, "reach": "hidden", "reason": "bench"}); code != http.StatusCreated {
		t.Fatal(code)
	}
	for _, q := range []string{"", "?include_hidden=true"} {
		code, m, body := h.subnetMap(h.viewer, "/api/v1/subnet/192.0.2.0%2F24/map"+q)
		if code != 200 {
			t.Fatalf("viewer → %d", code)
		}
		if e := entryAt(m, exIPa); e.State != "free" || e.Flags != nil || e.StableID != "" {
			t.Errorf("viewer%s: hidden device's address = %+v, want it free with nothing on it", q, e)
		}
		if strings.Contains(strings.ToLower(body), exMACa) || m.Counts.InUse != 3 {
			t.Errorf("viewer%s: the hidden device shows in the response (in use %d)", q, m.Counts.InUse)
		}
	}
	for _, tok := range []string{h.operator, testToken} {
		code, m, body := h.subnetMap(tok, "/api/v1/subnet/192.0.2.0%2F24/map")
		if code != 200 {
			t.Fatalf("→ %d", code)
		}
		e := entryAt(m, exIPa)
		if e.State != "active" {
			t.Errorf("hidden device's address state %q, want it kept in use", e.State)
		}
		if e.StableID != "" || e.Name != "" || e.MAC != "" || e.Family != "" || e.DeviceClass != "" || e.LastSeen != nil {
			t.Errorf("hidden entry leaks the device: %+v", e)
		}
		if !slices.Equal(e.Flags, []string{"hidden", "no-probe", "no-alert"}) {
			t.Errorf("hidden flags %v", e.Flags)
		}
		if strings.Contains(strings.ToLower(body), exMACa) {
			t.Error("the hidden device's MAC is in the response")
		}
		// Only host b's name disagreement is left to count.
		if slices.Contains(e.Flags, "conflict") || m.Counts.Conflicts != 1 || m.Counts.Identity != 0 {
			t.Error("a conflict about the hidden device is reported")
		}

		_, full, _ := h.subnetMap(tok, "/api/v1/subnet/192.0.2.0%2F24/map?include_hidden=true")
		hosts := h.hostsAs(tok, "?include_hidden=true")
		e = entryAt(full, exIPa)
		listed := slices.ContainsFunc(hosts, func(r HostRow) bool { return r.StableID == "mac:"+exMACa })
		if (e.StableID != "") != listed {
			t.Errorf("include_hidden: map shows the device %v, hosts lists it %v; the two reads must agree", e.StableID != "", listed)
		}
		if listed && !slices.Contains(e.Flags, "hidden") {
			t.Errorf("include_hidden entry flags %v lack hidden", e.Flags)
		}
	}
}

// A hidden exclusion is access control for viewers (2.0 B1): on every read a
// viewer gets nothing about the hidden device, include_hidden or not, while
// an operator with include_hidden still sees it.
func TestHiddenDeviceIsInvisibleToViewers(t *testing.T) {
	h := newMapHarness(t)
	ctx := context.Background()
	stable := "mac:" + exMACa
	if err := h.st.AppendEvents(ctx, []entity.Event{
		{At: time.Now(), Kind: "device_online", StableID: stable, Message: "bench device online"},
		{At: time.Now(), Kind: "device_online", StableID: "mac:" + exMACb, Message: "other device online"},
		{At: time.Now(), Kind: "device_offline", StableID: stable, Message: "bench device offline"},
	}); err != nil {
		t.Fatal(err)
	}
	if code, _ := h.create(h.operator, map[string]any{"target": exMACa, "reach": "hidden", "reason": "bench"}); code != http.StatusCreated {
		t.Fatal(code)
	}

	// A sync cursor stops at the last event the viewer was shown, so it does
	// not reveal the hidden device's later event.
	var page struct {
		Events []entity.Event `json:"events"`
		Cursor int64          `json:"cursor"`
	}
	_, out := h.do(h.viewer, "GET", "/api/v1/events?since=1", nil)
	_ = json.Unmarshal([]byte(out), &page)
	// Exclusion changes are in the history too (2.0 U4); the no-probe one
	// the harness made is visible to a viewer, the hidden one is not.
	var devices []entity.Event
	for _, e := range page.Events {
		if e.StableID != "" {
			devices = append(devices, e)
		}
		if e.Target == exMACa || e.New == string(entity.ReachHidden) {
			t.Errorf("viewer sees the hidden exclusion's event: %+v", e)
		}
	}
	if len(devices) != 1 || devices[0].StableID != "mac:"+exMACb || len(page.Events) == 0 || page.Cursor != page.Events[len(page.Events)-1].ID {
		t.Errorf("viewer events since 1 = %+v cursor %d, want only the other device's, and the cursor on the last shown", page.Events, page.Cursor)
	}
	// The log's size and its facets leave out the hidden device's rows.
	var vs, os Summary
	_, out = h.do(h.viewer, "GET", "/api/v1/summary", nil)
	_ = json.Unmarshal([]byte(out), &vs)
	_, out = h.do(h.operator, "GET", "/api/v1/summary?include_hidden=true", nil)
	_ = json.Unmarshal([]byte(out), &os)
	if vs.Observations == 0 || vs.Observations >= os.Observations {
		t.Errorf("viewer summary counts %d observations, operator with include_hidden %d", vs.Observations, os.Observations)
	}
	var vp, op ObservationsPage
	_, out = h.do(h.viewer, "GET", "/api/v1/observations", nil)
	_ = json.Unmarshal([]byte(out), &vp)
	_, out = h.do(h.operator, "GET", "/api/v1/observations?include_hidden=true", nil)
	_ = json.Unmarshal([]byte(out), &op)
	if slices.Contains(vp.Sources, string(observation.SourceFingerbank)) || !slices.Contains(op.Sources, string(observation.SourceFingerbank)) {
		t.Errorf("source facets: viewer %v, operator %v; only the hidden device has a fingerbank row", vp.Sources, op.Sources)
	}
	_, subnets := h.do(h.operator, "GET", "/api/v1/subnets", nil)
	var nets []entity.Subnet
	_ = json.Unmarshal([]byte(subnets), &nets)
	var netID int64
	for _, n := range nets {
		if n.CIDR == mapNet {
			netID = n.ID
		}
	}
	type read struct{ path, leak string }
	reads := []read{
		{"/api/v1/hosts?include_hidden=true", exMACa},
		{"/api/v1/subnet/192.0.2.0%2F24/map?include_hidden=true", exMACa},
		{"/api/v1/subnet?include_hidden=true&id=" + itoa(netID), exMACa},
		{"/api/v1/events?include_hidden=true", "bench device"},
		{"/api/v1/observations?include_hidden=true&q=" + exMACa, exMACa},
		{"/api/v1/export/hosts.csv?include_hidden=true", exMACa},
		{"/api/v1/export/inventory.json?include_hidden=true", exMACa},
		{"/api/v1/exclusions", exMACa},
		{"/api/v1/metrics", exMACa},
	}
	for _, rd := range reads {
		code, body := h.do(h.viewer, "GET", rd.path, nil)
		if code != 200 {
			t.Errorf("viewer %s → %d", rd.path, code)
		}
		if strings.Contains(strings.ToLower(body), rd.leak) {
			t.Errorf("viewer %s shows the hidden device", rd.path)
		}
		if rd.path == "/api/v1/metrics" {
			continue // no per-device series to compare against
		}
		if _, body := h.do(h.operator, "GET", rd.path, nil); !strings.Contains(strings.ToLower(body), rd.leak) {
			t.Errorf("operator %s with include_hidden lacks the hidden device", rd.path)
		}
	}
	if code, _ := h.do(h.viewer, "GET", "/api/v1/host?id="+stable, nil); code != http.StatusNotFound {
		t.Errorf("viewer host detail → %d, want 404", code)
	}
	if code, _ := h.do(h.operator, "GET", "/api/v1/host?id="+stable, nil); code != 200 {
		t.Errorf("operator host detail → %d", code)
	}
	// The viewer's hosts count matches the hosts it is shown.
	if n := len(h.hostsAs(h.viewer, "")); n != len(h.hostsAs(h.operator, "")) {
		t.Errorf("viewer sees %d hosts, operator without include_hidden %d", n, len(h.hostsAs(h.operator, "")))
	}
}

// A /22 is four beds stacked in one response; a /20 opens one bed at a time
// with a summary of all sixteen. RFC 5737's documentation ranges are single
// /24s, so the wider networks come from the RFC 2544 benchmarking range,
// 198.18.0.0/15.
func TestSubnetMapLargerPrefixes(t *testing.T) {
	h := newMapHarness(t)
	for _, c := range []string{"198.18.4.0/22", "198.18.16.0/20"} {
		if code, out := h.do(h.operator, "POST", "/api/v1/subnet/create", map[string]any{"cidr": c}); code != 200 {
			t.Fatalf("create %s → %d %s", c, code, out)
		}
	}
	code, m, _ := h.subnetMap(h.viewer, "/api/v1/subnet/198.18.4.0/22/map")
	if code != 200 || m.Beds != 4 || m.BedCount != 4 || len(m.Entries) != 1024 || len(m.Summary) != 4 {
		t.Fatalf("/22: %d beds=%d count=%d entries=%d summary=%d", code, m.Beds, m.BedCount, len(m.Entries), len(m.Summary))
	}
	if m.Entries[0].State != "network" || m.Entries[256].State != "free" || m.Entries[1023].State != "broadcast" {
		t.Errorf("/22 edges: %s %s %s", m.Entries[0].State, m.Entries[256].State, m.Entries[1023].State)
	}
	if m.Counts.Usable != 1022 {
		t.Errorf("/22 usable %d", m.Counts.Usable)
	}

	code, m, _ = h.subnetMap(h.viewer, "/api/v1/subnet/198.18.16.0/20/map")
	if code != 200 || m.Beds != 16 || m.BedCount != 1 || len(m.Entries) != 256 || len(m.Summary) != 16 {
		t.Fatalf("/20: %d beds=%d count=%d entries=%d", code, m.Beds, m.BedCount, len(m.Entries))
	}
	code, m, _ = h.subnetMap(h.viewer, "/api/v1/subnet/198.18.16.0/20/map?bed=15&beds=4")
	if code != 200 || m.BedFirst != 15 || m.BedCount != 1 || m.Entries[0].IP != "198.18.31.0" || m.Entries[255].State != "broadcast" {
		t.Errorf("/20 bed 15: %d first=%d count=%d %s", code, m.BedFirst, m.BedCount, m.Entries[0].IP)
	}
	if m.Summary[15].CIDR != "198.18.31.0/24" {
		t.Errorf("summary 15 = %+v", m.Summary[15])
	}
}

func TestSubnetMapRefusals(t *testing.T) {
	h := newMapHarness(t)
	for path, want := range map[string]int{
		"/api/v1/subnet/192.0.2.0%2F24/map?bed=1":  400,
		"/api/v1/subnet/192.0.2.0%2F24/map?beds=9": 400,
		"/api/v1/subnet/not-a-cidr/map":            400,
		"/api/v1/subnet/2001:db8::%2F64/map":       400,
		"/api/v1/subnet/198.18.0.0%2F15/map":       400,
		"/api/v1/subnet/198.51.100.0%2F24/map":     404,
	} {
		if code, _ := h.do(h.viewer, "GET", path, nil); code != want {
			t.Errorf("%s → %d, want %d", path, code, want)
		}
	}
	resp, err := http.Get(h.url + "/api/v1/subnet/192.0.2.0%2F24/map")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no auth → %d", resp.StatusCode)
	}
}
