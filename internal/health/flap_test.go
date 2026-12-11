package health

import (
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// collectorEvents counts the history rows about collectors.
func (r *rig) collectorEvents() map[string]int {
	r.t.Helper()
	kinds := []string{entity.EventCollectorCollapsed, entity.EventCollectorUnreachable, entity.EventCollectorPartial,
		entity.EventCollectorRecovered, entity.EventCollectorAccepted, entity.EventCollectorFlapping, entity.EventCollectorSteady}
	out := map[string]int{}
	for _, k := range kinds {
		if n := r.events(k); n > 0 {
			out[k] = n
		}
	}
	return out
}

// A collector that fails every other poll for a day is one flapping event in
// the history, not one per poll, and one more when it is steady again
// (2.0 B2). Before, this wrote 288 rows.
func TestFlappingCollectorIsCoalesced(t *testing.T) {
	r := newRig(t)
	r.history(12)
	flap := func(i int) []int {
		if i%2 == 0 {
			return nil
		}
		return span(1, 20)
	}
	r.run(24*time.Hour, flap, 20)
	got := r.collectorEvents()
	total := 0
	for _, n := range got {
		total += n
	}
	if got[entity.EventCollectorFlapping] != 1 || total > flapCount {
		t.Errorf("after a day of flapping: %v, want the first changes and one flapping event", got)
	}
	r.run(steadyAfter-5*time.Minute, always(span(1, 20)), 20)
	if n := r.events(entity.EventCollectorSteady); n != 0 {
		t.Errorf("%d steady events before steadyAfter, want 0", n)
	}
	r.run(10*time.Minute, always(span(1, 20)), 20)
	if n := r.events(entity.EventCollectorSteady); n != 1 {
		t.Errorf("%d steady events after steadyAfter, want 1", n)
	}
	evs, err := r.st.ListEvents(r.ctx, entity.EventFilter{Kinds: []string{entity.EventCollectorSteady}, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].New != StateOK {
		t.Errorf("steady event %+v, want it settled ok", evs)
	}
	// Steady again, a single outage is recorded as before.
	r.run(10*time.Minute, func(int) []int { return nil }, 20)
	if n := r.events(entity.EventCollectorUnreachable); n != got[entity.EventCollectorUnreachable]+1 {
		t.Errorf("%d unreachable events, want one more than before the flapping", n)
	}
}
