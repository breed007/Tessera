package diff

import "testing"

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
