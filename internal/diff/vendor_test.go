package diff

import (
	"testing"

	"github.com/breed007/Tessera/internal/entity"
)

// A vendor shown differently is a change a reviewer reads (2.0 E5); against an
// older build's replay, which has no vendor, it is listed as not compared
// rather than reported on every host.
func TestVendorCompared(t *testing.T) {
	old := h("mac:00:00:5e:00:53:50", []string{"00:00:5e:00:53:50"}, nil)
	old.Vendor = "Example Networks, Inc."
	cur := old
	cur.Vendor = "Example Networks"

	r := Compare([]Host{old}, []Host{cur}, Options{})
	if len(r.Changed) != 1 || len(r.Changed[0].Changes) != 1 {
		t.Fatalf("report %+v", r)
	}
	if c := r.Changed[0].Changes[0]; c.Field != FieldVendor || c.Old != old.Vendor || c.New != cur.Vendor {
		t.Errorf("change %+v", c)
	}

	old.Vendor = ""
	r = Compare([]Host{old}, []Host{cur}, Options{SkipVendor: true})
	if !r.Empty() {
		t.Errorf("vendor compared against a replay without one: %+v", r.Changed)
	}
	if len(r.NotCompared) != 1 || r.NotCompared[0] != FieldVendor {
		t.Errorf("not_compared = %v", r.NotCompared)
	}
}

// The vendor a host is compared on is the one the API shows: its first
// interface in MAC order that has one, whatever order the snapshot lists them.
func TestFromSnapshotVendor(t *testing.T) {
	snap := entity.Snapshot{
		Hosts: []entity.Host{{ID: 1, StableID: "mac:00:00:5e:00:53:51"}},
		Interfaces: []entity.Interface{
			{HostID: 1, MAC: "00:00:5e:00:53:53", OUIVendor: "Example Two"},
			{HostID: 1, MAC: "00:00:5e:00:53:52", OUIVendor: "Example One"},
			{HostID: 1, MAC: "00:00:5e:00:53:51"},
		},
	}
	if got := FromSnapshot(snap)[0].Vendor; got != "Example One" {
		t.Errorf("vendor = %q, want the first vendor in MAC order", got)
	}
}
