package health

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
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
		return tr.State("unifi")
	}

	for i := 0; i < DefaultMinCycles; i++ {
		if s := rec(50); s.State != StateLearning {
			t.Fatalf("cycle %d: state %s, want learning until %d earlier cycles", i+1, s.State, DefaultMinCycles)
		}
	}
	if s := rec(48); s.State != StateOK || s.Baseline != 50 || s.HoldingOffline {
		t.Fatalf("armed state = %+v, want ok at baseline 50, holding nothing", s)
	}
	// Exactly half is not a collapse; below half is.
	if s := rec(25); s.State != StateOK {
		t.Fatalf("25 of 50: %s, want ok", s.State)
	}
	if s := rec(5); s.State != StateCollapsed || !s.HoldingOffline || s.Reason == "" {
		t.Fatalf("5 of 50: %+v, want collapsed, holding, with a reason", s)
	}

	// A restart keeps the collapse: the samples are stored.
	tr2 := newTracker(st, c)
	if err := tr2.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if !tr2.Collapsed("unifi") {
		t.Fatal("collapse lost across a restart")
	}

	// Recovery ends the collapse and starts a stale window of grace.
	s := rec(47)
	if s.State != StateOK || !s.HoldingOffline || s.HoldUntil == nil || !s.HoldUntil.Equal(c.t.Add(DefaultStaleAfter)) {
		t.Fatalf("recovery: %+v, want ok and holding until a stale window from now", s)
	}
	c.t = c.t.Add(DefaultStaleAfter)
	if tr.State("unifi").HoldingOffline || tr.AnyHolding() {
		t.Fatal("still holding a stale window after recovery")
	}
}

// The baseline is frozen during a collapse: no amount of low samples, and no
// shortage of history, clears the warning before the window has passed.
// Then the smaller count is accepted as the new baseline.
func TestCollapseIsAcceptedOnlyAfterTheWindow(t *testing.T) {
	for _, hist := range []int{8, 576} {
		st := newStore(t)
		ctx := context.Background()
		c := &clock{t: t0}
		tr := newTracker(st, c)
		for i := 0; i < hist; i++ {
			c.t = c.t.Add(5 * time.Minute)
			tr.Record(ctx, "proxmox", 40)
		}
		start := c.t.Add(5 * time.Minute)
		var cleared time.Duration
		for i := 0; i < 12*60; i++ {
			c.t = c.t.Add(5 * time.Minute)
			tr.Record(ctx, "proxmox", 12)
			if !tr.Collapsed("proxmox") {
				cleared = c.t.Sub(start)
				break
			}
		}
		if cleared != DefaultWindow {
			t.Fatalf("history %d: warning cleared after %v, want exactly the %v window", hist, cleared, DefaultWindow)
		}
		if s := tr.State("proxmox"); s.State != StateOK || s.Baseline != 12 || s.HoldingOffline {
			t.Fatalf("history %d: after acceptance %+v, want ok at the new baseline of 12, holding nothing", hist, s)
		}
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

// Stored history of a collector this process no longer runs holds nothing.
func TestUnwatchedCollectorHoldsNothing(t *testing.T) {
	st := newStore(t)
	c := &clock{t: t0}
	tr := newTracker(st, c)
	tr.Fail(context.Background(), "proxmox:3", errors.New("removed from the configuration"))
	if !tr.AnyHolding() {
		t.Fatal("an unreachable collector does not hold")
	}
	tr.Watch("unifi")
	if tr.AnyHolding() || len(tr.States()) != 0 {
		t.Fatal("a collector that is no longer configured still holds")
	}
}

func TestParamsKeepTheWindowPastStaleAfter(t *testing.T) {
	p := Params{Window: 20 * time.Hour, StaleAfter: 24 * time.Hour}.normalized()
	if p.Window < p.StaleAfter+MinWindowMargin {
		t.Fatalf("window %v not past stale_after %v", p.Window, p.StaleAfter)
	}
}

// ── End to end: a stub collector, the reconciler and the alert engine ──────

// stub is a collector that reports cycles through collector.Health, the way
// the pollers do.
type stub struct {
	*collector.Health
	sink *observation.Sink
}

// cycle reports the hosts it sees, or, with hosts nil, a failed read.
func (s *stub) cycle(t *testing.T, at time.Time, hosts []int) {
	t.Helper()
	if hosts == nil {
		s.CycleFailed(errors.New("connection refused"))
		return
	}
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

// rig wires a stub collector to a tracker, the reconciler and the alert
// engine over one store, with a webhook that records what it is sent.
type rig struct {
	t     *testing.T
	ctx   context.Context
	st    *sqlite.Store
	c     *clock
	tr    *Tracker
	ctl   *stub
	rc    *reconcile.Reconciler
	al    *alert.Engine
	mu    sync.Mutex
	hooks []alert.Event
}

func newRig(t *testing.T) *rig {
	r := &rig{t: t, ctx: context.Background(), st: newStore(t), c: &clock{t: t0}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		var ev alert.Event
		_ = json.Unmarshal(b, &ev)
		r.mu.Lock()
		r.hooks = append(r.hooks, ev)
		r.mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	r.ctl = &stub{Health: collector.NewHealth("stubctl", ""), sink: observation.NewSink("stubctl", r.st)}
	r.ctl.SetCycleObserver(func(name string, n int, err error) { r.tr.Observe(name, n, err) })
	r.rc = reconcile.New(r.st, nil, reconcile.Params{Now: r.c.now})
	r.al = alert.New(r.st, alert.Config{Enabled: true, Kind: "webhook", URL: srv.URL, Offline: true, Online: true}, nil)
	r.al.SetAbsenceHold(func(ctx context.Context, snap entity.Snapshot, h entity.Host) bool {
		return r.tr.Holds(ctx, r.st.CollectorsForSubjects, snap, h)
	})
	r.restart()
	return r
}

// restart builds a new tracker from the stored samples, as a daemon restart
// does.
func (r *rig) restart() {
	r.tr = newTracker(r.st, r.c)
	r.tr.Watch("stubctl")
	if err := r.tr.Load(r.ctx); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) step() {
	r.t.Helper()
	if _, err := r.rc.Rebuild(r.ctx); err != nil {
		r.t.Fatal(err)
	}
	if err := r.al.Process(r.ctx); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) events(kind string) int {
	r.t.Helper()
	evs, err := r.st.ListEvents(r.ctx, entity.EventFilter{Kinds: []string{kind}, Limit: 1000})
	if err != nil {
		r.t.Fatal(err)
	}
	return len(evs)
}

func (r *rig) webhooks() []alert.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]alert.Event(nil), r.hooks...)
}

// run polls every 5 minutes for d, the stub reporting hosts(i) on poll i,
// and rebuilds and processes alerts every 30 minutes. It fails the test the
// first time the offline count exceeds maxOffline.
func (r *rig) run(d time.Duration, hosts func(i int) []int, maxOffline int) {
	r.t.Helper()
	for i := 0; i < int(d/(5*time.Minute)); i++ {
		r.c.t = r.c.t.Add(5 * time.Minute)
		r.ctl.cycle(r.t, r.c.t, hosts(i))
		if i%6 == 5 {
			r.step()
			if n := r.events(alert.TypeOffline); n > maxOffline {
				r.t.Fatalf("at %v: %d device_offline events, want at most %d (state %+v)", r.c.t.Sub(t0), n, maxOffline, r.tr.State("stubctl"))
			}
		}
	}
}

func always(hosts []int) func(int) []int { return func(int) []int { return hosts } }

// history runs n healthy cycles of twenty devices, then the silent baseline.
func (r *rig) history(n int) {
	for i := 0; i < n; i++ {
		r.c.t = r.c.t.Add(5 * time.Minute)
		r.ctl.cycle(r.t, r.c.t, span(1, 20))
	}
	r.step()
}

// The E6 verify, as QA ran it: two days of history at a five-minute poll,
// then the stub returns a tenth of its median for thirty hours, well past
// stale_after. The warning stands throughout and no device_offline fires.
func TestWesRealisticCollapse48h(t *testing.T) {
	r := newRig(t)
	r.history(576)
	r.run(30*time.Hour, always(span(1, 2)), 0)
	if !r.tr.Collapsed("stubctl") {
		t.Fatalf("warning cleared before the window: %+v", r.tr.State("stubctl"))
	}
}

// The same with only eight cycles of history: the length of the history does
// not shorten the warning.
func TestWesRealisticCollapseFresh(t *testing.T) {
	r := newRig(t)
	r.history(8)
	r.run(30*time.Hour, always(span(1, 2)), 0)
	if !r.tr.Collapsed("stubctl") {
		t.Fatalf("warning cleared before the window: %+v", r.tr.State("stubctl"))
	}
}

// A controller that cannot be read for longer than stale_after holds its
// devices and shows as unreachable. When it answers again, the devices it
// reports come back without an event.
func TestWesUnreachable(t *testing.T) {
	r := newRig(t)
	r.history(576)
	r.run(30*time.Hour, always(nil), 0)
	if s := r.tr.State("stubctl"); s.State != StateUnreachable || !s.HoldingOffline || s.Error == "" {
		t.Fatalf("after 30 hours of failed reads: %+v, want unreachable and holding", s)
	}
	r.run(2*time.Hour, always(span(1, 20)), 0)
	if n := r.events(alert.TypeOnline); n != 0 {
		t.Fatalf("%d device_online events after the controller came back, want 0 (the devices never went offline)", n)
	}
}

// A count that falls 20% a cycle is still caught: the decline reaches half
// the baseline within a few cycles, and nothing goes offline.
func TestGradualDeclineIsACollapse(t *testing.T) {
	r := newRig(t)
	r.history(12)
	n := 20.0
	r.run(30*time.Hour, func(int) []int {
		n *= 0.8
		return span(1, max(int(n), 2))
	}, 0)
	if !r.tr.Collapsed("stubctl") {
		t.Fatalf("a gradual decline to a tenth was not a collapse: %+v", r.tr.State("stubctl"))
	}
}

// A restart in the middle of a collapse, and again in the middle of an
// outage, keeps the hold.
func TestRestartMidCollapseKeepsTheHold(t *testing.T) {
	r := newRig(t)
	r.history(12)
	r.run(6*time.Hour, always(span(1, 2)), 0)
	r.restart()
	if !r.tr.Collapsed("stubctl") {
		t.Fatal("collapse lost across a restart")
	}
	r.run(12*time.Hour, always(nil), 0)
	r.restart()
	if s := r.tr.State("stubctl"); s.State != StateUnreachable {
		t.Fatalf("outage lost across a restart: %+v", s)
	}
	r.run(12*time.Hour, always(nil), 0)
}

// Recovery: the devices the collector reports again come back silently. The
// ones it still does not report get a full stale window from the recovery,
// then go offline with one summary notification, not one per device.
func TestRecoveryGivesAStaleWindowThenOneSummary(t *testing.T) {
	r := newRig(t)
	r.history(12)
	r.run(30*time.Hour, always(span(1, 2)), 0)
	recovered := r.c.t
	r.run(DefaultStaleAfter-time.Hour, always(span(1, 15)), 0)
	if n := r.events(alert.TypeOnline); n != 0 {
		t.Fatalf("%d device_online events on recovery, want 0", n)
	}
	r.run(3*time.Hour, always(span(1, 15)), 5)
	if n := r.events(alert.TypeOffline); n != 5 {
		t.Fatalf("%d device_offline events a stale window after recovery at %v, want 5", n, recovered.Sub(t0))
	}
	if hooks := r.webhooks(); len(hooks) != 1 || hooks[0].Subject != "" || hooks[0].Type != alert.TypeOffline {
		t.Fatalf("webhooks = %+v, want one summary", hooks)
	}
}

// A real shrink: after the full window at the smaller count it is accepted,
// and the devices still missing go offline at once, each in the history and
// all in one notification.
func TestRealShrinkIsAcceptedAfterTheWindow(t *testing.T) {
	r := newRig(t)
	r.history(12)
	r.run(DefaultWindow-time.Hour, always(span(1, 2)), 0)
	r.run(2*time.Hour, always(span(1, 2)), 18)
	if r.tr.Collapsed("stubctl") {
		t.Fatal("still collapsed after the window")
	}
	if n := r.events(alert.TypeOffline); n != 18 {
		t.Fatalf("%d device_offline events after the shrink was accepted, want 18", n)
	}
	if hooks := r.webhooks(); len(hooks) != 1 {
		t.Fatalf("%d webhooks after the shrink was accepted, want one summary", len(hooks))
	}
}

// A device a healthy collector also saw is not held, and one that was
// already missing from a healthy cycle before the collapse is not held.
func TestHoldsOnlyDevicesTheTroubleHides(t *testing.T) {
	r := newRig(t)
	if _, err := observation.NewSink("passive", r.st).Record(r.ctx, observation.SourcePassiveARP, observation.SubjectMAC, mac(3),
		observation.AttrIPBinding, ip(3), 90, observation.At(t0)); err != nil {
		t.Fatal(err)
	}
	r.history(12)
	// Devices 19 and 20 leave while the collector is healthy, long enough for
	// eighteen to be its usual count.
	r.run(3*time.Hour, always(span(1, 18)), 0)
	r.run(30*time.Hour, always(span(1, 2)), 3)
	if n := r.events(alert.TypeOffline); n != 3 {
		t.Fatalf("%d device_offline events, want 3 (the device a healthy collector also saw, and the two that left before)", n)
	}
}
