package sqlite

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// RecentAddresses pairs each recent ip_binding address with its MAC and
// lists recent address subjects with none; HostnamesFor reads only the
// hostname rows of the subjects asked for.
func TestRecentAddressesAndHostnamesFor(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	add := func(at time.Time, st2 observation.SubjectType, subj string, attr observation.Attribute, val string) {
		t.Helper()
		if _, err := st.Append(ctx, observation.Observation{ObservedAt: at, Source: observation.SourceDHCPLeases, CollectorID: "dhcp",
			SubjectType: st2, Subject: subj, Attribute: attr, Value: val, Confidence: 90}); err != nil {
			t.Fatal(err)
		}
	}
	add(now, observation.SubjectMAC, "02:00:00:00:20:4f", observation.AttrIPBinding, "192.0.2.79")
	add(now, observation.SubjectMAC, "02:00:00:00:20:4f", observation.AttrHostname, "synthetic-a")
	add(now, observation.SubjectIPv4, "192.0.2.80", observation.AttrDeviceClass, "camera")
	add(now.Add(-time.Hour), observation.SubjectMAC, "02:00:00:00:20:50", observation.AttrIPBinding, "192.0.2.81")
	add(now, observation.SubjectMAC, "02:00:00:00:20:50", observation.AttrHostname, "synthetic-b")

	got, err := st.RecentAddresses(ctx, now.Add(-10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	want := []store.AddressSighting{{MAC: "02:00:00:00:20:4f", Addr: "192.0.2.79", Source: observation.SourceDHCPLeases}, {MAC: "", Addr: "192.0.2.80"}}
	slices.SortFunc(got, func(a, b store.AddressSighting) int { return strings.Compare(a.MAC+a.Addr, b.MAC+b.Addr) })
	if !slices.Equal(got, want) {
		t.Errorf("RecentAddresses = %v, want %v", got, want)
	}

	names, err := st.HostnamesFor(ctx, []string{"02:00:00:00:20:4f", "192.0.2.80"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []string{"synthetic-a"}) {
		t.Errorf("HostnamesFor = %v, want [synthetic-a]", names)
	}
	if names, err := st.HostnamesFor(ctx, nil); err != nil || names != nil {
		t.Errorf("HostnamesFor(nil) = %v, %v", names, err)
	}
}
