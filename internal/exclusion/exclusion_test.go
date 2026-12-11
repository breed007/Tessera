package exclusion

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

func TestParseTarget(t *testing.T) {
	good := []struct {
		in   string
		kind entity.TargetKind
		norm string
	}{
		{"192.0.2.7", entity.TargetIP, "192.0.2.7"},
		{" 192.0.2.7 ", entity.TargetIP, "192.0.2.7"},
		{"192.0.2.7/32", entity.TargetIP, "192.0.2.7"},
		{"198.51.100.0/24", entity.TargetCIDR, "198.51.100.0/24"},
		{"2001:db8::1", entity.TargetIP, "2001:db8::1"},
		{"2001:db8::/64", entity.TargetCIDR, "2001:db8::/64"},
		{"00:00:5E:00:53:01", entity.TargetMAC, "00:00:5e:00:53:01"},
		{"00-00-5e-00-53-02", entity.TargetMAC, "00:00:5e:00:53:02"},
		{"0000.5e00.5303", entity.TargetMAC, "00:00:5e:00:53:03"},
		{"Decoy.Example.", entity.TargetFQDN, "decoy.example"},
		{"00005E005304", entity.TargetMAC, "00:00:5e:00:53:04"},
		{"0:0:5e:0:53:5", entity.TargetMAC, "00:00:5e:00:53:05"},
		{"2001:db8::5e:53", entity.TargetIP, "2001:db8::5e:53"},
		{"host-1.lab.example", entity.TargetFQDN, "host-1.lab.example"},
		// A host name shaped like a dotted MAC is a host name unless all
		// three groups are hex (2.0 B1).
		{"cafe.babe.home", entity.TargetFQDN, "cafe.babe.home"},
		{"0000.5e00.53zz", entity.TargetFQDN, "0000.5e00.53zz"},
		{"cafe.babe.beef", entity.TargetFQDN, "cafe.babe.beef"},
		{"dead.beef.cafe", entity.TargetFQDN, "dead.beef.cafe"},
		{"cafe.babe.bee5", entity.TargetMAC, "ca:fe:ba:be:be:e5"},
		// Eight colon groups are an IPv6 address in full form, whatever the
		// width of the groups; only six groups are ever a MAC.
		{"1:2:3:4:5:6:7:8", entity.TargetIP, "1:2:3:4:5:6:7:8"},
		{"1:2:3:4:5:6:7:800", entity.TargetIP, "1:2:3:4:5:6:7:800"},
	}
	for _, c := range good {
		kind, norm, err := ParseTarget(c.in)
		if err != nil || kind != c.kind || norm != c.norm {
			t.Errorf("ParseTarget(%q) = %s %q %v, want %s %q", c.in, kind, norm, err, c.kind, c.norm)
		}
	}
	bad := map[string]string{
		"":                        "required",
		"   ":                     "required",
		"00:00:5e:00:53:01:00:11": "8-byte hardware address",
		"192.0.2.5/24":            "host bits",
		"192.0.2.0/33":            "CIDR",
		"300.1.2.3":               "letter", // all-numeric is not a host name
		"00:00:5e:00:53":          "",
		"00:00:5e:00:53:01:02":    "MAC",
		"zz:00:5e:00:53:01":       "",
		"bad_host!.example":       "not allowed",
		"printer":                 "fully qualified", // single label: depends on the search list
		"00-00-5e-00-53-0g":       "MAC",
		"00:00:00:00:00:00":       "broadcast",
		"ff:ff:ff:ff:ff:ff":       "broadcast",
		"0.0.0.0":                 "device address",
		"255.255.255.255":         "device address",
		"127.0.0.1":               "device address",
		"::1":                     "device address",
		"localhost.":              "fully qualified",
		"host.localhost":          "localhost",
		"192.0.2":                 "letter",
		"-lead.example":           "hyphen",
		"a..example":              "label",
		"'; drop table x; --":     "",
		strings.Repeat("a", 254):  "253",
	}
	for in, want := range bad {
		if _, _, err := ParseTarget(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseTarget(%q) err = %v, want one mentioning %q", in, err, want)
		}
	}
}

func TestNewOperatorValidates(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	if _, err := NewOperator("192.0.2.1", "maybe", "", nil, false, "op", now); err == nil {
		t.Error("an unknown reach was accepted")
	}
	if _, err := NewOperator("192.0.2.1", entity.ReachNoProbe, "", &past, false, "op", now); err == nil {
		t.Error("an expiry in the past was accepted")
	}
	if _, err := NewOperator("192.0.2.1", entity.ReachNoProbe, strings.Repeat("x", MaxReasonLen+1), nil, false, "op", now); err == nil {
		t.Error("an over-long reason was accepted")
	}
	for _, bad := range []string{"line\nbreak", "tab\there", "bidi \u202e override", "zero\u200bwidth"} {
		if _, err := NewOperator("192.0.2.1", entity.ReachNoProbe, bad, nil, false, "op", now); err == nil {
			t.Errorf("reason %q was accepted", bad)
		}
	}
	tooFar := now.AddDate(0, 0, MaxExpiryDays+1)
	if _, err := NewOperator("192.0.2.1", entity.ReachNoProbe, "", &tooFar, false, "op", now); err == nil {
		t.Error("an expiry beyond the cap was accepted")
	}
	for _, wide := range []string{"0.0.0.0/0", "10.0.0.0/8", "2001:db8::/32"} {
		if _, err := NewOperator(wide, entity.ReachNoProbe, "", nil, false, "op", now); !errors.Is(err, ErrBroad) {
			t.Errorf("%s without confirmation: err = %v, want ErrBroad", wide, err)
		}
		if _, err := NewOperator(wide, entity.ReachNoProbe, "", nil, true, "op", now); err != nil {
			t.Errorf("%s with confirmation: %v", wide, err)
		}
	}
	if _, err := NewOperator("198.51.100.0/16", entity.ReachNoProbe, "", nil, false, "op", now); err == nil {
		t.Error("host bits on a /16 were accepted")
	}
	e, err := NewOperator(" 192.0.2.0/24 ", entity.ReachHidden, "  lab bench  ", &future, false, "op", now)
	if err != nil {
		t.Fatal(err)
	}
	if e.Target != "192.0.2.0/24" || e.Kind != entity.TargetCIDR || e.Origin != entity.OriginOperator || e.Reason != "lab bench" || e.CreatedBy != "op" || !e.ExpiresAt.Equal(future) {
		t.Errorf("NewOperator = %+v", e)
	}
}

func TestReachIsCumulativeOnlyForHidden(t *testing.T) {
	for _, c := range []struct {
		r                      entity.Reach
		probe, alert, hideList bool
	}{
		{entity.ReachNoProbe, true, false, false},
		{entity.ReachNoAlert, false, true, false},
		{entity.ReachHidden, true, true, true},
	} {
		if c.r.NoProbe() != c.probe || c.r.NoAlert() != c.alert || c.r.Hidden() != c.hideList {
			t.Errorf("%s: no-probe %v no-alert %v hidden %v", c.r, c.r.NoProbe(), c.r.NoAlert(), c.r.Hidden())
		}
	}
}

// memStore is an in-memory Store that records saved resolutions.
type memStore struct {
	mu       sync.Mutex
	rows     []entity.Exclusion
	snap     entity.Snapshot
	resolved map[int64][]string
	listErr  error
}

func (m *memStore) ListExclusions(context.Context) ([]entity.Exclusion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listErr != nil {
		return nil, m.listErr
	}
	out := make([]entity.Exclusion, len(m.rows))
	for i, r := range m.rows {
		if a, ok := m.resolved[r.ID]; ok {
			r.Resolved = a
		}
		out[i] = r
	}
	return out, nil
}

func (m *memStore) SetExclusionResolved(_ context.Context, id int64, addrs []string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.resolved == nil {
		m.resolved = map[int64][]string{}
	}
	m.resolved[id] = addrs
	return nil
}

func (m *memStore) LoadEntities(context.Context) (entity.Snapshot, error) { return m.snap, nil }

// flakyResolver answers from addrs until down is set.
type flakyResolver struct {
	mu    sync.Mutex
	addrs map[string][]netip.Addr
	down  bool
}

func (f *flakyResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errors.New("server misbehaving")
	}
	return f.addrs[host], nil
}

var ip = netip.MustParseAddr

func fqdnRow() entity.Exclusion {
	return entity.Exclusion{ID: 1, Kind: entity.TargetFQDN, Target: "decoy.example", Reach: entity.ReachNoProbe, Origin: entity.OriginOperator}
}

// A failed resolution keeps the previous cycle's addresses: an exclusion
// never silently stops applying because DNS did.
func TestFQDNFailureKeepsExcluding(t *testing.T) {
	st := &memStore{rows: []entity.Exclusion{fqdnRow()}}
	res := &flakyResolver{addrs: map[string][]netip.Addr{"decoy.example": {ip("192.0.2.11"), ip("192.0.2.12")}}}
	r := New(st, nil)
	r.SetResolver(res)
	ctx := context.Background()
	if err := r.Refresh(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if !r.Blocked(ip("192.0.2.11")) || !r.Blocked(ip("192.0.2.12")) || r.Blocked(ip("192.0.2.13")) {
		t.Fatal("first resolution did not exclude exactly the returned addresses")
	}

	res.mu.Lock()
	res.down = true
	res.mu.Unlock()
	if err := r.Refresh(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if !r.Blocked(ip("192.0.2.11")) || !r.Blocked(ip("192.0.2.12")) {
		t.Error("a failed resolution lifted the exclusion")
	}

	// An empty answer is treated the same as a failure.
	res.mu.Lock()
	res.down, res.addrs = false, map[string][]netip.Addr{}
	res.mu.Unlock()
	_ = r.Refresh(ctx, nil)
	if !r.Blocked(ip("192.0.2.11")) {
		t.Error("an empty resolution lifted the exclusion")
	}

	// A successful new answer replaces the old one for this cycle.
	res.mu.Lock()
	res.addrs = map[string][]netip.Addr{"decoy.example": {ip("192.0.2.20")}}
	res.mu.Unlock()
	_ = r.Refresh(ctx, nil)
	if !r.Blocked(ip("192.0.2.20")) || r.Blocked(ip("192.0.2.11")) {
		t.Error("a new resolution did not replace the previous addresses")
	}
}

// The last good resolution is persisted, so a fresh process whose DNS is down
// from the start still excludes it.
func TestFQDNRestartWithDNSDownStillExcludes(t *testing.T) {
	st := &memStore{rows: []entity.Exclusion{fqdnRow()}}
	first := New(st, nil)
	first.SetResolver(&flakyResolver{addrs: map[string][]netip.Addr{"decoy.example": {ip("192.0.2.11")}}})
	if err := first.Refresh(context.Background(), nil); err != nil {
		t.Fatal(err)
	}

	restarted := New(st, nil)
	restarted.SetResolver(&flakyResolver{down: true})
	if err := restarted.Refresh(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !restarted.Blocked(ip("192.0.2.11")) {
		t.Error("after a restart with DNS down, the persisted addresses were not excluded")
	}
	// Load (no DNS at all) behaves the same.
	loaded := New(st, nil)
	_ = loaded.Load(context.Background())
	if !loaded.Blocked(ip("192.0.2.11")) {
		t.Error("Load did not use the persisted addresses")
	}
}

// A store failure keeps the current set rather than lifting it.
func TestReloadFailureKeepsCurrentSet(t *testing.T) {
	st := &memStore{rows: []entity.Exclusion{{ID: 1, Kind: entity.TargetIP, Target: "192.0.2.1", Reach: entity.ReachNoProbe, Origin: entity.OriginOperator}}}
	r := New(st, nil)
	_ = r.Load(context.Background())
	st.listErr = errors.New("database is locked")
	if err := r.Load(context.Background()); err == nil {
		t.Fatal("want the store error back")
	}
	if !r.Blocked(ip("192.0.2.1")) {
		t.Error("a failed reload lifted the exclusion")
	}
}

func TestExpiryAndApproval(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Minute)
	st := &memStore{rows: []entity.Exclusion{
		{ID: 1, Kind: entity.TargetIP, Target: "192.0.2.1", Reach: entity.ReachNoProbe, Origin: entity.OriginOperator, ExpiresAt: &expires},
		{ID: 2, Kind: entity.TargetIP, Target: "192.0.2.2", Reach: entity.ReachNoProbe, Origin: entity.OriginSuggested},
		{ID: 3, Kind: entity.TargetIP, Target: "192.0.2.3", Reach: entity.ReachNoProbe, Origin: entity.OriginSuggested, ApprovedAt: &now},
		{ID: 4, Kind: entity.TargetIP, Target: "192.0.2.4", Reach: entity.ReachNoProbe, Origin: entity.OriginController},
	}}
	r := New(st, nil)
	clock := now
	r.SetClock(func() time.Time { return clock })
	_ = r.Load(context.Background())

	if !r.Blocked(ip("192.0.2.1")) {
		t.Error("an unexpired exclusion did not apply")
	}
	if r.Blocked(ip("192.0.2.2")) {
		t.Error("a pending suggestion took effect before approval")
	}
	if !r.Blocked(ip("192.0.2.3")) || !r.Blocked(ip("192.0.2.4")) {
		t.Error("an approved suggestion or a controller exclusion did not apply")
	}
	// Expiry takes effect at the moment it passes, without a reload.
	clock = expires
	if r.Blocked(ip("192.0.2.1")) {
		t.Error("an expired exclusion still applied")
	}
}

func TestMACTargetFollowsTheDevice(t *testing.T) {
	hostID := int64(7)
	st := &memStore{
		rows: []entity.Exclusion{{ID: 1, Kind: entity.TargetMAC, Target: "00:00:5e:00:53:01", Reach: entity.ReachNoProbe, Origin: entity.OriginOperator}},
		snap: entity.Snapshot{
			Interfaces: []entity.Interface{{HostID: hostID, MAC: "00:00:5e:00:53:01"}},
			Addresses: []entity.Address{
				{IP: "192.0.2.9", HostID: &hostID, State: entity.StateActive},
				{IP: "192.0.2.10", MAC: "00:00:5e:00:53:01", State: entity.StateStale},
				{IP: "192.0.2.11", MAC: "00:00:5e:00:53:01", State: entity.StateFree}, // aged out: the address a returning device takes back
			},
		},
	}
	r := New(st, nil)
	// The kernel has just seen the device at a third address.
	if err := r.Refresh(context.Background(), map[string]string{"192.0.2.12": "00:00:5e:00:53:01", "192.0.2.13": "00:00:5e:00:53:99"}); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{"192.0.2.9": true, "192.0.2.10": true, "192.0.2.12": true, "192.0.2.11": true, "192.0.2.13": false} {
		if got := r.Blocked(ip(addr)); got != want {
			t.Errorf("Blocked(%s) = %v, want %v", addr, got, want)
		}
	}
	if got := r.Addresses(1); len(got) != 4 {
		t.Errorf("Addresses = %v, want the four bindings", got)
	}

	// The device's record goes (forgotten, or pruned): its last-known
	// addresses stay excluded, in this process and after a restart.
	st.snap = entity.Snapshot{}
	if err := r.Refresh(context.Background(), map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if !r.Blocked(ip("192.0.2.9")) || !r.Blocked(ip("192.0.2.11")) {
		t.Error("a MAC target lost its last-known addresses when the binding disappeared")
	}
	restarted := New(st, nil)
	_ = restarted.Load(context.Background())
	if !restarted.Blocked(ip("192.0.2.9")) || !restarted.Blocked(ip("192.0.2.12")) {
		t.Error("after a restart, a MAC target's last-known addresses were not excluded")
	}

	// Seen at a new address: that address replaces the old set.
	st.snap = entity.Snapshot{Addresses: []entity.Address{{IP: "192.0.2.40", MAC: "00:00:5e:00:53:01", State: entity.StateActive}}}
	_ = r.Refresh(context.Background(), map[string]string{})
	if !r.Blocked(ip("192.0.2.40")) || r.Blocked(ip("192.0.2.9")) {
		t.Error("a MAC target seen at a new address did not move with it")
	}
}

func snapshotForApply() entity.Snapshot {
	h1, h2, h3, h4 := int64(1), int64(2), int64(3), int64(4)
	return entity.Snapshot{
		Hosts: []entity.Host{
			{ID: h1, StableID: "mac:00:00:5e:00:53:01"},
			{ID: h2, StableID: "mac:00:00:5e:00:53:02"},
			{ID: h3, StableID: "ip:192.0.2.30"},
			{ID: h4, StableID: "mac:00:00:5e:00:53:04"},
		},
		Interfaces: []entity.Interface{{HostID: h1, MAC: "00:00:5e:00:53:01"}, {HostID: h2, MAC: "00:00:5e:00:53:02"}, {HostID: h4, MAC: "00:00:5e:00:53:04"}},
		Addresses: []entity.Address{
			{IP: "192.0.2.10", HostID: &h1, MAC: "00:00:5e:00:53:01", State: entity.StateActive},
			{IP: "192.0.2.20", HostID: &h2, MAC: "00:00:5e:00:53:02", State: entity.StateActive},
			{IP: "192.0.2.30", HostID: &h3, State: entity.StateActive},
			{IP: "192.0.2.40", HostID: &h4, State: entity.StateActive},
			{IP: "192.0.2.50", State: entity.StateActive}, // no host yet
		},
		Services:  []entity.Service{{HostID: &h2, Proto: "tcp", Port: 22}, {HostID: &h4, Proto: "tcp", Port: 80}},
		Topology:  []entity.Topology{{HostID: h2, Switch: "sw", SwitchPort: "1"}},
		Conflicts: []entity.Conflict{{Subject: "00:00:5e:00:53:02", Attribute: "hostname"}, {Subject: "00:00:5e:00:53:04", Attribute: "hostname"}},
	}
}

func TestApplyAndHide(t *testing.T) {
	st := &memStore{rows: []entity.Exclusion{
		{ID: 1, Kind: entity.TargetMAC, Target: "00:00:5e:00:53:01", Reach: entity.ReachNoAlert, Reason: "guest phone", Origin: entity.OriginOperator},
		{ID: 2, Kind: entity.TargetIP, Target: "192.0.2.20", Reach: entity.ReachHidden, Reason: "lab", Origin: entity.OriginOperator},
		{ID: 3, Kind: entity.TargetCIDR, Target: "192.0.2.0/24", Reach: entity.ReachNoProbe, Reason: "whole lab", Origin: entity.OriginOperator},
		{ID: 4, Kind: entity.TargetIP, Target: "192.0.2.50", Reach: entity.ReachHidden, Origin: entity.OriginOperator},
	}}
	r := New(st, nil)
	_ = r.Load(context.Background())
	snap := snapshotForApply()
	r.Apply(&snap)
	got := map[string]*entity.ExclusionMark{}
	ignored := map[string]bool{}
	for _, h := range snap.Hosts {
		got[h.StableID], ignored[h.StableID] = h.Exclusion, h.Ignored
	}
	// The widest reach wins: no-alert over the /24's no-probe, hidden over both.
	if m := got["mac:00:00:5e:00:53:01"]; m == nil || m.Reach != entity.ReachNoAlert || m.Reason != "guest phone" || !ignored["mac:00:00:5e:00:53:01"] {
		t.Errorf("MAC host: %+v ignored=%v", m, ignored["mac:00:00:5e:00:53:01"])
	}
	for _, h := range snap.Hosts {
		if h.StableID == "mac:00:00:5e:00:53:01" && (len(h.Exclusions) != 2 || h.Exclusions[0].Reach != entity.ReachNoAlert || h.Exclusions[1].Reach != entity.ReachNoProbe) {
			t.Errorf("all applicable exclusions, widest first: %+v", h.Exclusions)
		}
	}
	if m := got["mac:00:00:5e:00:53:02"]; m == nil || m.Reach != entity.ReachHidden || !ignored["mac:00:00:5e:00:53:02"] {
		t.Errorf("hidden host: %+v", m)
	}
	if m := got["ip:192.0.2.30"]; m == nil || m.Reach != entity.ReachNoProbe || ignored["ip:192.0.2.30"] {
		t.Errorf("no-probe host must be marked but still alert: %+v ignored=%v", m, ignored["ip:192.0.2.30"])
	}

	view := r.Hide(snap)
	if len(view.Hosts) != 3 {
		t.Errorf("hidden host still listed: %d hosts", len(view.Hosts))
	}
	for _, a := range view.Addresses {
		if a.IP == "192.0.2.20" || a.IP == "192.0.2.50" {
			t.Errorf("hidden address %s still listed", a.IP)
		}
	}
	if len(view.Services) != 1 || len(view.Topology) != 0 || len(view.Conflicts) != 1 || len(view.Interfaces) != 2 {
		t.Errorf("hidden host's attachments remain: %d services, %d topology, %d conflicts, %d interfaces",
			len(view.Services), len(view.Topology), len(view.Conflicts), len(view.Interfaces))
	}
	if full := r.View(snapshotForApply(), true); len(full.Hosts) != 4 {
		t.Error("includeHidden did not return every host")
	}
}

// Ignored comes only from exclusions: a stored flag from the 1.x log does not
// survive Apply, so deleting the exclusion brings the device back.
func TestApplyClearsStaleIgnored(t *testing.T) {
	r := New(&memStore{}, nil)
	_ = r.Load(context.Background())
	snap := snapshotForApply()
	snap.Hosts[0].Ignored = true
	r.Apply(&snap)
	if snap.Hosts[0].Ignored || snap.Hosts[0].Exclusion != nil {
		t.Error("a host with no exclusion stayed ignored")
	}
}

// A nil registry (a server built without a store) excludes nothing and never
// panics, whichever method is called.
func TestNilRegistryIsInert(t *testing.T) {
	var r *Registry
	if r.Blocked(ip("192.0.2.1")) || r.Addresses(1) != nil || r.Load(context.Background()) != nil || r.Refresh(context.Background(), nil) != nil {
		t.Error("a nil registry did something")
	}
	snap := snapshotForApply()
	if v := r.View(snap, false); len(v.Hosts) != len(snap.Hosts) {
		t.Error("a nil registry hid hosts")
	}
}
