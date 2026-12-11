package health

import (
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

func flapEveryOther(i int) []int {
	if i%2 == 0 {
		return nil
	}
	return span(1, 20)
}

func (r *rig) collectorTotal() int {
	n := 0
	for _, c := range r.collectorEvents() {
		n += c
	}
	return n
}

// Flapping survives a restart (2.0 B2): a restart in the middle of it does
// not start the count again, and the steady row still comes when it ends.
func TestFlappingSurvivesARestart(t *testing.T) {
	r := newRig(t)
	r.history(12)
	for k := 0; k < 4; k++ {
		r.run(6*time.Hour, flapEveryOther, 20)
		r.restart()
	}
	if got := r.collectorEvents(); got[entity.EventCollectorFlapping] != 1 || r.collectorTotal() > flapCount {
		t.Errorf("a day of flapping with restarts: %v, want the first changes and one flapping event", got)
	}
	r.run(2*time.Hour, always(span(1, 20)), 20)
	if n := r.events(entity.EventCollectorSteady); n != 1 {
		t.Errorf("%d steady events, want 1", n)
	}
}

// A daemon that restarts every ten minutes while its collector flaps writes
// a handful of rows a day, not one per change.
func TestFlappingThroughACrashLoop(t *testing.T) {
	r := newRig(t)
	r.history(12)
	for k := 0; k < 144; k++ {
		r.run(10*time.Minute, flapEveryOther, 20)
		r.restart()
	}
	if got := r.collectorEvents(); got[entity.EventCollectorFlapping] != 1 || r.collectorTotal() > flapCount {
		t.Errorf("24 hours restarting every 10 minutes: %v, want the first changes and one flapping event", got)
	}
}
