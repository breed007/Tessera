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
	sink  *observation.Sink
	every bool // write every cycle's sightings, not just the half hour's
}

// cycle reports the hosts it sees, or, with hosts nil, a failed read.
func (s *stub) cycle(t *testing.T, at time.Time, hosts []int) {
	t.Helper()
	if hosts == nil {
		s.CycleFailed(errors.New("connection refused"))
		return
	}
	s.observe(t, at, hosts)
	s.Cycle(len(hosts))
}

// observe writes the hosts' sightings, on the half hour only unless every
// is set. The rig rebuilds on the half hour, so finer sightings mostly add
// to the size of the log, and a smaller log keeps the multi-day tests fast
// under -race.
func (s *stub) observe(t *testing.T, at time.Time, hosts []int) {
	t.Helper()
	if !s.every && at.Minute()%30 != 0 {
		return
	}
	for _, i := range hosts {
		if _, err := s.sink.Record(context.Background(), observation.SourceUniFi, observation.SubjectMAC, mac(i),
			observation.AttrIPBinding, ip(i), 90, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
}

// partial reports a cycle that read hosts and could not read the parts
// holding unread.
func (s *stub) partial(t *testing.T, at time.Time, hosts []int, unread []string) {
	t.Helper()
	s.observe(t, at, hosts)
	s.CyclePartial(len(hosts)+len(unread), unread, errors.New("node offline"))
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
	r.ctl.SetCycleObserver(func(name string, c collector.Cycle) { r.tr.Observe(name, c) })
	r.rc = reconcile.New(r.st, nil, reconcile.Params{Now: r.c.now})
	r.al = alert.New(r.st, alert.Config{Enabled: true, Kind: "webhook", URL: srv.URL, Offline: true, Online: true}, nil)
	r.al.SetClock(r.c.now)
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
	r.tr.SetEventLog(r.st.AppendEvents)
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
		// The last cycles before the trouble are where a device's last
		// sighting is weighed against the collector's full cycles.
		r.ctl.every = i >= n-6
		r.ctl.cycle(r.t, r.c.t, span(1, 20))
	}
	r.ctl.every = false
	r.step()
}

// The E6 verify, as QA ran it: two days of history at a five-minute poll,
// then the stub returns a tenth of its median for thirty hours, well past
// stale_after. The warning stands throughout and no device_offline fires.
func TestWesRealisticCollapse48h(t *testing.T) {
	t.Parallel() // multi-day simulation; independent rig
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
	t.Parallel() // multi-day simulation; independent rig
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
	r.run(3*time.Hour, always(span(1, 2)), 0)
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

// In the change history (2.0 U4) a collapse is one warning, and the devices
// still gone when it is accepted are one batch: every departure carries the
// same cause and recorded time, so the changes view shows a single item. A
// restart mid-collapse replays the samples without recording the collapse
// again.
func TestCollapseIsOneGroupInTheHistory(t *testing.T) {
	r := newRig(t)
	r.history(12)
	r.run(6*time.Hour, always(span(1, 2)), 0)
	r.restart()
	r.run(DefaultWindow-5*time.Hour, always(span(1, 2)), 18)
	if n := r.events(entity.EventCollectorCollapsed); n != 1 {
		t.Errorf("%d collapse events, want 1", n)
	}
	if n := r.events(entity.EventCollectorAccepted); n != 1 {
		t.Errorf("%d accepted events, want 1", n)
	}
	evs, err := r.st.ListEvents(r.ctx, entity.EventFilter{Kinds: []string{entity.EventOffline}, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 18 {
		t.Fatalf("%d departures, want 18", len(evs))
	}
	for _, e := range evs {
		if e.Cause != entity.EventCauseHeld || !e.RecordedAt.Equal(evs[0].RecordedAt) {
			t.Fatalf("departure %+v, want cause held and one recorded time", e)
		}
	}
	sum, err := r.st.SummarizeEvents(r.ctx, entity.EventSummaryFilter{Kinds: []string{entity.EventOffline}})
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Counts) != 1 || sum.Counts[0].Count != 18 || sum.Counts[0].Batch == "" {
		t.Errorf("summary counts %+v, want one batch of 18", sum.Counts)
	}
}

// The grace after a recovery never takes a hold past its bound: a collapse
// that recovers late leaves its missing devices held only until the window
// from the start of the trouble, then they go offline in one summary.
func TestHoldEndsAtTheWindowEvenInTheGrace(t *testing.T) {
	r := newRig(t)
	r.history(12)
	start := r.c.t
	r.run(30*time.Hour, always(span(1, 2)), 0)
	r.run(start.Add(DefaultWindow-time.Hour).Sub(r.c.t), always(span(1, 15)), 0)
	r.run(2*time.Hour, always(span(1, 15)), 5)
	if n := r.events(alert.TypeOffline); n != 5 {
		t.Fatalf("%d device_offline events at the bound, want 5", n)
	}
	if hooks := r.webhooks(); len(hooks) != 1 || hooks[0].Subject != "" {
		t.Fatalf("webhooks = %+v, want one summary", hooks)
	}
}

// released checks that device 20, gone since left, was reported offline once,
// in a summary, within the window of its departure (plus one alert step).
func (r *rig) released(left time.Time) {
	r.t.Helper()
	evs, err := r.st.ListEvents(r.ctx, entity.EventFilter{Kinds: []string{alert.TypeOffline}, Limit: 10})
	if err != nil {
		r.t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].StableID == "" {
		r.t.Fatalf("offline events = %+v, want device 20 once", evs)
	}
	if d := evs[0].At.Sub(left); d < -time.Second || d > time.Second {
		r.t.Fatalf("offline stamped %v, want its departure at %v", evs[0].At, left)
	}
	if hooks := r.webhooks(); len(hooks) != 1 || hooks[0].Subject != "" || hooks[0].Type != alert.TypeOffline {
		r.t.Fatalf("webhooks = %+v, want one summary", hooks)
	}
}

// A controller that alternates between failing and answering for five days
// does not hold a device that really left: the hold is bounded by the window
// from its departure, then it goes offline in one summary (Wes, round 3).
func TestIntermittentFailuresDoNotHoldForever(t *testing.T) {
	t.Parallel() // multi-day simulation; independent rig
	r := newRig(t)
	r.history(576)
	left := r.c.t
	flap := func(i int) []int {
		if i%2 == 0 {
			return nil
		}
		return span(1, 19)
	}
	r.run(DefaultWindow-time.Hour, flap, 0)
	r.run(90*time.Minute, flap, 1)
	if n := r.events(alert.TypeOffline); n != 1 {
		t.Fatalf("%d device_offline events by the bound, want 1", n)
	}
	r.run(5*24*time.Hour-DefaultWindow, flap, 1)
	r.released(left)
}

// A failed poll every twenty hours: whether the device that left goes offline
// when it turns stale or is held for a while, it goes offline once, within
// the window of its departure.
func TestRareFailuresDoNotHoldForever(t *testing.T) {
	t.Parallel() // multi-day simulation; independent rig
	r := newRig(t)
	r.history(576)
	polls := 0
	blip := func(int) []int {
		polls++
		if polls%240 == 0 {
			return nil
		}
		return span(1, 19)
	}
	r.run(DefaultWindow+30*time.Minute, blip, 1)
	if n := r.events(alert.TypeOffline); n != 1 {
		t.Fatalf("%d device_offline events by the bound, want 1", n)
	}
	r.run(24*time.Hour, blip, 1)
	if hooks := r.webhooks(); len(hooks) != 1 || hooks[0].Type != alert.TypeOffline {
		t.Fatalf("webhooks = %+v, want one offline notification", hooks)
	}
}

// A restart while the controller is unreachable, an outage longer than
// stale_after, and a device gone when it answers again: the device is held to
// the bound, then reported once in a summary.
func TestRestartDuringAnOutageStillReleasesAtTheBound(t *testing.T) {
	t.Parallel() // multi-day simulation; independent rig
	r := newRig(t)
	r.history(576)
	left := r.c.t
	r.run(time.Hour, always(nil), 0)
	r.restart()
	r.run(30*time.Hour, always(nil), 0)
	r.restart()
	r.run(left.Add(DefaultWindow-time.Hour).Sub(r.c.t), always(span(1, 19)), 0)
	r.run(26*time.Hour, always(span(1, 19)), 1)
	r.released(left)
}

// A slow decline, one device an hour, is a collapse once it crosses half the
// baseline. Nothing goes offline until the first device to leave reaches the
// window; then each goes as its own hold ends, and every notification is a
// summary, never a device's own.
func TestSlowDeclineIsHeldToTheBound(t *testing.T) {
	t.Parallel() // multi-day simulation; independent rig
	r := newRig(t)
	r.history(576)
	start := r.c.t
	r.run(18*time.Hour, func(i int) []int { return span(1, 20-i/12) }, 0)
	r.run(start.Add(DefaultWindow).Sub(r.c.t), always(span(1, 2)), 0)
	r.run(24*time.Hour, always(span(1, 2)), 18)
	if n := r.events(alert.TypeOffline); n != 18 {
		t.Fatalf("%d device_offline events after the decline, want 18", n)
	}
	for _, h := range r.webhooks() {
		if h.Subject != "" {
			t.Fatalf("webhook %+v is a device's own, want only summaries", h)
		}
	}
}

// After a shrink is accepted, the network returns: the eighteen come back in
// one summary, the baseline is learned again from the return, and a second
// collapse is caught and released in one summary like the first.
func TestSecondCollapseAfterAcceptance(t *testing.T) {
	t.Parallel() // multi-day simulation; independent rig
	r := newRig(t)
	r.history(576)
	r.run(50*time.Hour, always(span(1, 2)), 18)
	if n, hooks := r.events(alert.TypeOffline), r.webhooks(); n != 18 || len(hooks) != 1 {
		t.Fatalf("after acceptance: %d offline, %d webhooks; want 18 and one summary", n, len(hooks))
	}
	r.run(2*time.Hour, always(span(1, 20)), 18)
	hooks := r.webhooks()
	if n := r.events(alert.TypeOnline); n != 18 || len(hooks) != 2 || hooks[1].Type != alert.TypeOnline || hooks[1].Subject != "" {
		t.Fatalf("after the return: %d online, webhooks %+v; want 18 and one more summary", n, hooks)
	}
	r.run(26*time.Hour, always(span(1, 2)), 18)
	if !r.tr.Collapsed("stubctl") {
		t.Fatalf("the second drop was not a collapse: %+v", r.tr.State("stubctl"))
	}
	r.run(24*time.Hour, always(span(1, 2)), 36)
	if n, hooks := r.events(alert.TypeOffline), r.webhooks(); n != 36 || len(hooks) != 3 || hooks[2].Subject != "" {
		t.Fatalf("after the second acceptance: %d offline, webhooks %+v; want 36 and one more summary", n, hooks)
	}
}

// A partial read holds only the devices of the part that could not be read:
// a device that really left a part that read fine goes offline as usual, and
// the unread part's devices are held to the bound, then go in one summary.
func TestPartialReadHoldsOnlyTheUnreadPart(t *testing.T) {
	t.Parallel() // multi-day simulation; independent rig
	r := newRig(t)
	r.history(576)
	var unread []string
	for i := 16; i <= 20; i++ {
		unread = append(unread, mac(i))
	}
	read := append(span(1, 13), 15) // device 14 leaves for real
	for range 30 * 12 {
		r.c.t = r.c.t.Add(5 * time.Minute)
		r.ctl.partial(t, r.c.t, read, unread)
		if r.c.t.Minute()%30 == 0 {
			r.step()
		}
	}
	if s := r.tr.State("stubctl"); s.State != StateOK || !s.HoldingOffline || s.Unread != 5 {
		t.Fatalf("partial read: %+v, want ok, holding the five unread devices", s)
	}
	if n := r.events(alert.TypeOffline); n != 1 {
		t.Fatalf("%d device_offline events during the partial read, want 1 (the device that left a part that read fine)", n)
	}
	if hooks := r.webhooks(); len(hooks) != 1 || hooks[0].Subject == "" {
		t.Fatalf("webhooks = %+v, want the one device's own notification", hooks)
	}
	for range 20 * 12 {
		r.c.t = r.c.t.Add(5 * time.Minute)
		r.ctl.partial(t, r.c.t, read, unread)
		if r.c.t.Minute()%30 == 0 {
			r.step()
		}
	}
	if n := r.events(alert.TypeOffline); n != 6 {
		t.Fatalf("%d device_offline events past the bound, want 6", n)
	}
	if hooks := r.webhooks(); len(hooks) != 2 || hooks[1].Subject != "" {
		t.Fatalf("webhooks = %+v, want a summary for the five", hooks)
	}
}

// Downtime (or a clock jump) longer than the window in the middle of a
// collapse ends every hold at once. The devices the collapse was hiding each
// get their event, and the webhook gets one summary, not one per device.
func TestLongGapMidCollapseSendsOneSummary(t *testing.T) {
	r := newRig(t)
	r.history(576)
	r.run(6*time.Hour, always(span(1, 2)), 0)
	before := len(r.webhooks())
	r.c.t = r.c.t.Add(72 * time.Hour)
	r.restart()
	r.run(30*time.Minute, always(span(1, 2)), 18)
	if n := r.events(alert.TypeOffline); n != 18 {
		t.Fatalf("%d device_offline events, want 18", n)
	}
	hooks := r.webhooks()[before:]
	var offline []alert.Event
	for _, h := range hooks {
		if h.Type == alert.TypeOffline {
			offline = append(offline, h)
		}
	}
	if len(offline) != 1 || offline[0].Subject != "" {
		t.Fatalf("offline webhooks = %+v, want one summary", offline)
	}
}

// A restart in the middle of a long partial read keeps the unread part held.
// The restarted collector reports a failed cycle until it has read every part
// once, and the partial samples before the restart count as full cycles, so
// without the stored unread set those devices went offline at stale_after
// instead of at the bound.
func TestRestartDuringAPartialReadKeepsTheUnreadPartHeld(t *testing.T) {
	r := newRig(t)
	r.history(576)
	var unread []string
	for i := 16; i <= 20; i++ {
		unread = append(unread, mac(i))
	}
	for range 12 * 12 {
		r.c.t = r.c.t.Add(5 * time.Minute)
		r.ctl.partial(t, r.c.t, span(1, 15), unread)
		if r.c.t.Minute()%30 == 0 {
			r.step()
		}
	}
	r.restart()
	if s := r.tr.State("stubctl"); s.Unread != 5 {
		t.Fatalf("after the restart: %+v, want the five unread devices held", s)
	}
	r.run(24*time.Hour, always(nil), 0)
}

// A clock set back extends neither the grace after a recovery nor the hold:
// both run on the time that really passed.
func TestClockSetBackDoesNotExtendTheHold(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	c := &clock{t: t0}
	tr := newTracker(st, c)
	for range 12 {
		c.t = c.t.Add(5 * time.Minute)
		tr.Record(ctx, "unifi", 20)
	}
	seen := c.t
	c.t = c.t.Add(5 * time.Minute)
	tr.Fail(ctx, "unifi", errors.New("connection refused"))

	// Ten hours on, the clock is set back ten hours.
	c.t = c.t.Add(10 * time.Hour)
	if !tr.holdsFor("unifi", seen, nil) {
		t.Fatal("not holding ten hours into the outage")
	}
	c.t = c.t.Add(-10 * time.Hour)
	if !tr.holdsFor("unifi", seen, nil) {
		t.Fatal("not holding after the clock was set back")
	}
	// The bound comes when the window has really passed, ten hours earlier
	// by the clock.
	c.t = seen.Add(DefaultWindow - 10*time.Hour - time.Minute)
	if !tr.holdsFor("unifi", seen, nil) {
		t.Fatal("released before the window had passed")
	}
	c.t = seen.Add(DefaultWindow - 10*time.Hour)
	if tr.holdsFor("unifi", seen, nil) {
		t.Fatal("the clock set back extended the hold")
	}

	// The grace after a recovery: set back five hours just after it starts.
	tr.Record(ctx, "unifi", 20)
	recovered := c.t
	if s := tr.State("unifi"); s.HoldUntil == nil {
		t.Fatalf("no grace after the recovery: %+v", s)
	}
	c.t = c.t.Add(-5 * time.Hour)
	_ = tr.State("unifi")
	c.t = recovered.Add(DefaultStaleAfter - 5*time.Hour)
	if s := tr.State("unifi"); s.HoldUntil != nil {
		t.Fatalf("the clock set back extended the grace: %+v", s)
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
