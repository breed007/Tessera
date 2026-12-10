package health

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/alert"
	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/reconcile"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func newStore(t *testing.T) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

// clock is a settable time source shared by the tracker and the reconciler.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTracker(st Store, c *clock) *Tracker {
	tr := New(st, Params{}, nil)
	tr.now = c.now
	return tr
}

func TestTrackerLearnsArmsCollapsesAndRecovers(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	c := &clock{t: t0}
	tr := newTracker(st, c)
	rec := func(n int) Collector {
		t.Helper()
		c.t = c.t.Add(5 * time.Minute)
		tr.Record(ctx, "unifi", n)
		return tr.States()[0]
	}

	for i := 0; i < DefaultMinCycles; i++ {
		if s := rec(50); s.State != StateLearning {
			t.Fatalf("cycle %d: state %s, want learning until %d earlier cycles", i+1, s.State, DefaultMinCycles)
		}
	}
	if s := rec(48); s.State != StateOK || s.Baseline != 50 {
		t.Fatalf("armed state = %+v, want ok at baseline 50", s)
	}
	// Exactly half is not a collapse; below half is.
	if s := rec(25); s.State != StateOK {
		t.Fatalf("25 of 50: %s, want ok", s.State)
	}
	if s := rec(5); s.State != StateCollapsed || s.Reason == "" {
		t.Fatalf("5 of 50: %+v, want collapsed with a reason", s)
	}
	if !tr.Collapsed("unifi") || !tr.AnyCollapsed() {
		t.Fatal("Collapsed and AnyCollapsed disagree with States")
	}

	// A restart keeps the collapse: the samples are stored.
	tr2 := newTracker(st, c)
	if err := tr2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if !tr2.Collapsed("unifi") {
		t.Fatal("collapse lost across a restart")
	}

	if s := rec(47); s.State != StateOK {
		t.Fatalf("recovery: %s, want ok", s.State)
	}
}

// A network that really got smaller re-baselines: once the small counts are
// most of the window, the median is the new size and the warning clears.
func TestTrackerRebaselinesASustainedShrink(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	c := &clock{t: t0}
	tr := newTracker(st, c)
	for i := 0; i < 10; i++ {
		c.t = c.t.Add(time.Hour)
		tr.Record(ctx, "proxmox", 40)
	}
	collapsedCycles := 0
	for i := 0; i < 30; i++ {
		c.t = c.t.Add(time.Hour)
		tr.Record(ctx, "proxmox", 12)
		if !tr.Collapsed("proxmox") {
			break
		}
		collapsedCycles++
	}
	if collapsedCycles == 0 || collapsedCycles > 11 {
		t.Fatalf("warned for %d cycles after the shrink, want some and at most 11 (re-baselined)", collapsedCycles)
	}
	// Old samples fall out of the window too.
	c.t = c.t.Add(DefaultWindow + time.Hour)
	if got := tr.States(); len(got) != 0 {
		t.Fatalf("states after the window passed = %+v, want none", got)
	}
}

func TestTrackerIgnoresTinyCollectors(t *testing.T) {
	st := newStore(t)
	c := &clock{t: t0}
	tr := newTracker(st, c)
	for i := 0; i < 10; i++ {
		c.t = c.t.Add(time.Minute)
		tr.Record(context.Background(), "dns", 2)
	}
	c.t = c.t.Add(time.Minute)
	tr.Record(context.Background(), "dns", 0)
	if tr.Collapsed("dns") {
		t.Fatal("a collector that usually reports 2 devices raised a collapse")
	}
}

// stub is a collector that reports cycles through collector.Health, the way
// the pollers do.
type stub struct {
	*collector.Health
	sink *observation.Sink
}

func (s *stub) cycle(t *testing.T, at time.Time, hosts []int) {
	t.Helper()
	for _, i := range hosts {
		if _, err := s.sink.Record(context.Background(), observation.SourceUniFi, observation.SubjectMAC, mac(i),
			observation.AttrIPBinding, ip(i), 90, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	s.Cycle(len(hosts))
}

func mac(i int) string { return fmt.Sprintf("02:00:00:00:e6:%02x", i) }
func ip(i int) string  { return fmt.Sprintf("198.51.100.%d", i) }

func span(from, to int) []int {
	var out []int
	for i := from; i <= to; i++ {
		out = append(out, i)
	}
	return out
}

// The E6 verify: a collector stub returning a tenth of its median raises the
// warning and produces no device_offline events for the devices only it saw.
// A device something healthy also saw still goes offline, and once the
// smaller network is the new baseline the held devices are reported.
func TestCollapseRaisesWarningAndNoOfflineEvents(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	c := &clock{t: t0}
	tr := newTracker(st, c)
	ctl := &stub{Health: collector.NewHealth("stubctl", ""), sink: observation.NewSink("stubctl", st)}
	ctl.SetCycleObserver(func(name string, n int) { tr.Record(ctx, name, n) })
	rc := reconcile.New(st, nil, reconcile.Params{Now: c.now})
	al := alert.New(st, alert.Config{}, nil)
	al.SetAbsenceHold(func(ctx context.Context, snap entity.Snapshot, h entity.Host) bool {
		return tr.Holds(ctx, st.CollectorsForSubjects, snap, h)
	})
	// Host 20 is also heard by a healthy collector.
	if _, err := observation.NewSink("passive", st).Record(ctx, observation.SourcePassiveARP, observation.SubjectMAC, mac(20),
		observation.AttrIPBinding, ip(20), 90, observation.At(t0)); err != nil {
		t.Fatal(err)
	}
	step := func() {
		t.Helper()
		if _, err := rc.Rebuild(ctx); err != nil {
			t.Fatal(err)
		}
		if err := al.Process(ctx); err != nil {
			t.Fatal(err)
		}
	}
	offline := func() map[string]bool {
		t.Helper()
		evs, err := st.ListEvents(ctx, entity.EventFilter{Kinds: []string{alert.TypeOffline}, Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, e := range evs {
			out[e.StableID] = true
		}
		return out
	}

	// Twenty devices a cycle, long enough to arm.
	for i := 0; i < 8; i++ {
		c.t = c.t.Add(5 * time.Minute)
		ctl.cycle(t, c.t, span(1, 20))
	}
	step() // the silent baseline: all twenty online

	// The stub now returns a tenth of its median.
	c.t = c.t.Add(5 * time.Minute)
	ctl.cycle(t, c.t, span(1, 2))
	if !tr.Collapsed("stubctl") {
		t.Fatalf("2 of a usual 20 did not raise the warning: %+v", tr.States())
	}

	// A day later, still collapsed, the eighteen it stopped reporting have
	// aged out of active.
	c.t = c.t.Add(25 * time.Hour)
	ctl.cycle(t, c.t, span(1, 2))
	step()
	got := offline()
	if len(got) != 1 || !got["mac:"+mac(20)] {
		t.Fatalf("offline events during the collapse = %v, want only the device a healthy collector also saw", got)
	}

	// The network really is smaller: the small count becomes the baseline,
	// the warning clears, and the absences are read.
	for i := 0; i < 20 && tr.Collapsed("stubctl"); i++ {
		c.t = c.t.Add(5 * time.Minute)
		ctl.cycle(t, c.t, span(1, 2))
	}
	if tr.Collapsed("stubctl") {
		t.Fatal("a sustained smaller count never re-baselined")
	}
	step()
	if got := offline(); len(got) != 18 {
		t.Fatalf("offline events after re-baselining = %d, want 18 (17 held, then 1 earlier)", len(got))
	}
}
