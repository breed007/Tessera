package sqlite

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// Collector errors stored before redaction lose their credentials the next
// time the database is migrated; other events are left as they are (2.0 U6).
func TestMigrateScrubsStoredCollectorErrors(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "scrub.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaky := `technitium: Get "http://admin:ZZPASS@192.0.2.53:5380/api/zones/list?token=ZZSECRET": connection refused`
	keep := `see http://192.0.2.80/?q=kept`
	if err := st.AppendEvents(ctx, []entity.Event{
		{At: now, Kind: entity.EventCollectorUnreachable, Target: "dns", Message: "dns could not be read.", New: leaky},
		{At: now, Kind: entity.EventNewDevice, StableID: "mac:00:00:5e:00:53:44", Message: keep},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	evs, err := st.ListEvents(ctx, entity.EventFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		all := e.Message + e.Old + e.New
		if strings.Contains(all, "ZZSECRET") || strings.Contains(all, "ZZPASS") {
			t.Errorf("secret survived the scrub: %+v", e)
		}
		if e.Kind == entity.EventCollectorUnreachable && e.New != `technitium: Get "http://192.0.2.53:5380/api/zones/list?token=redacted": connection refused` {
			t.Errorf("scrubbed text %q", e.New)
		}
		if e.Kind == entity.EventNewDevice && e.Message != keep {
			t.Errorf("a non-collector event was rewritten: %q", e.Message)
		}
	}
}
