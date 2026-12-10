package diff

import (
	"strings"
	"testing"
)

func h(key string, macs, addrs []string) Host {
	return Host{Key: key, DeviceClass: "computer", MACs: macs, Addresses: addrs}
}

// A late-arriving MAC re-keys a host; it is reported once, as a re-key, not as
// one host leaving and another arriving.
func TestRekeyByAddress(t *testing.T) {
	before := []Host{h("ip:192.0.2.40", nil, []string{"192.0.2.40"})}
	after := []Host{h("mac:00:00:5e:00:53:40", []string{"00:00:5e:00:53:40"}, []string{"192.0.2.40"})}
	r := Compare(before, after, Options{})
	if len(r.Rekeyed) != 1 || r.Rekeyed[0].MatchedBy != "address" || len(r.Appeared)+len(r.Disappeared) != 0 {
		t.Fatalf("report %+v", r)
	}
}

// A MAC outranks an address: an address can move between devices.
func TestRekeyPrefersMAC(t *testing.T) {
	before := []Host{h("mac:00:00:5e:00:53:41", []string{"00:00:5e:00:53:41"}, []string{"192.0.2.41"})}
	after := []Host{h("host:invented-id", []string{"00:00:5e:00:53:41"}, []string{"192.0.2.41"})}
	r := Compare(before, after, Options{})
	if len(r.Rekeyed) != 1 || r.Rekeyed[0].MatchedBy != "mac" || r.Rekeyed[0].Match != "00:00:5e:00:53:41" {
		t.Fatalf("report %+v", r)
	}
}

// An identifier shared by two candidates proves nothing: no pairing is guessed.
func TestRekeyAmbiguousIsNotPaired(t *testing.T) {
	before := []Host{h("ip:192.0.2.42", nil, []string{"192.0.2.42"})}
	after := []Host{
		h("mac:00:00:5e:00:53:42", []string{"00:00:5e:00:53:42"}, []string{"192.0.2.42"}),
		h("mac:00:00:5e:00:53:43", []string{"00:00:5e:00:53:43"}, []string{"192.0.2.42"}),
	}
	r := Compare(before, after, Options{})
	if len(r.Rekeyed) != 0 || len(r.Appeared) != 2 || len(r.Disappeared) != 1 {
		t.Fatalf("report %+v", r)
	}
}

// Rule order is not a change; a different rule is.
func TestRulesComparedAsSet(t *testing.T) {
	a := Host{Key: "k", DeviceClass: "NAS", DeviceClassBy: "inferred", DeviceClassRules: []string{"port:nfs-dsm", "vendor:nas-maker"}}
	b := a
	b.DeviceClassRules = []string{"vendor:nas-maker", "port:nfs-dsm"}
	if r := Compare([]Host{a}, []Host{b}, Options{}); !r.Empty() {
		t.Errorf("reordered rules reported: %+v", r)
	}
	b.DeviceClassRules = []string{"vendor:nas-maker"}
	r := Compare([]Host{a}, []Host{b}, Options{})
	if len(r.Changed) != 1 || r.Changed[0].Changes[0].Field != FieldDeviceClass {
		t.Errorf("changed rule not reported: %+v", r)
	}
	if r := Compare([]Host{a}, []Host{b}, Options{SkipProvenance: true}); !r.Empty() {
		t.Errorf("provenance compared with SkipProvenance: %+v", r)
	}
}

// Two devices that held the same DHCP address at different times are not one
// device re-keyed: each has its own MAC, and the MACs say they differ.
func TestRekeyAddressIgnoredBetweenMACHosts(t *testing.T) {
	before := []Host{h("mac:00:00:5e:00:53:44", []string{"00:00:5e:00:53:44"}, []string{"192.0.2.44"})}
	after := []Host{h("mac:00:00:5e:00:53:45", []string{"00:00:5e:00:53:45"}, []string{"192.0.2.44"})}
	r := Compare(before, after, Options{})
	if len(r.Rekeyed) != 0 || len(r.Appeared) != 1 || len(r.Disappeared) != 1 {
		t.Fatalf("report %+v", r)
	}
}

// Two hosts that trade MACs under unchanged keys have both changed.
func TestMACSwapReported(t *testing.T) {
	before := []Host{
		h("host:one", []string{"00:00:5e:00:53:46"}, nil),
		h("host:two", []string{"00:00:5e:00:53:47"}, nil),
	}
	after := []Host{
		h("host:one", []string{"00:00:5e:00:53:47"}, nil),
		h("host:two", []string{"00:00:5e:00:53:46"}, nil),
	}
	r := Compare(before, after, Options{})
	if len(r.Changed) != 2 {
		t.Fatalf("report %+v", r)
	}
	for _, c := range r.Changed {
		if len(c.Changes) != 1 || c.Changes[0].Field != "macs" {
			t.Errorf("%s: %+v, want one macs change", c.Key, c.Changes)
		}
	}
}

// Shared identifiers are listed even when no host differs.
func TestTextListsSharedWithoutDifferences(t *testing.T) {
	var b strings.Builder
	key := "tlsfp:" + strings.Repeat("ab", 32)
	if err := WriteText(&b, Report{SharedDeviceIDs: []string{key}}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.Contains(out, "no differences") || !strings.Contains(out, key) {
		t.Errorf("text report:\n%s\nwant no differences and the shared identifier", out)
	}
}
