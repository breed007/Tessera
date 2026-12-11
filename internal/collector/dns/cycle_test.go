package dns

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/observation"
)

// One source failing is a partial read: only the addresses that source
// returned last time are held, and the other source's records are vouched for
// as usual (2.0 E6).
func TestOneSourceDownHoldsOnlyItsRecords(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.hosts"), filepath.Join(dir, "b.hosts")
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(a, "198.51.100.1 one.example\n198.51.100.2 two.example\n")
	write(b, "198.51.100.3 three.example\n")

	c := New(Config{HostsFiles: []string{a, b}})
	var got []collector.Cycle
	c.SetCycleObserver(func(_ string, cy collector.Cycle) { got = append(got, cy) })
	sink := observation.NewSink("dns", nopAppender{})

	c.runOnce(context.Background(), sink)
	if cy := got[len(got)-1]; cy.Err != nil || cy.Devices != 3 {
		t.Fatalf("full read: %+v, want three records", cy)
	}
	if err := os.Remove(b); err != nil {
		t.Fatal(err)
	}
	c.runOnce(context.Background(), sink)
	cy := got[len(got)-1]
	if cy.Err == nil || !cy.Partial || cy.Devices != 3 || !slices.Equal(cy.Unread, []string{"198.51.100.3"}) {
		t.Fatalf("one source down: %+v, want a partial read holding only that source's address", cy)
	}
	if err := os.Remove(a); err != nil {
		t.Fatal(err)
	}
	c.runOnce(context.Background(), sink)
	if cy := got[len(got)-1]; cy.Err == nil || cy.Partial {
		t.Fatalf("every source down: %+v, want a failed cycle", cy)
	}
}
