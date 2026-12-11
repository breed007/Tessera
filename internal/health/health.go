// Package health watches each polling collector for two failures that look
// like devices leaving and are not (2.0 E6): a collapse, where a controller
// that usually reports 50 clients suddenly reports 3, and an outage, where it
// cannot be read at all.
//
// Each collector that runs in cycles (the controller and hypervisor pollers,
// the lease and DNS readers, the active sweep) reports every cycle: how many
// devices it returned, or that it could not read them.
//
//   - Baseline: the median of the collector's healthy samples from the last
//     Window (default 48 hours), not counting the newest.
//   - Armed: once there are at least MinCycles earlier samples (default 6) and
//     the baseline is at least MinBaseline devices. A collector that has only
//     ever seen two devices cannot meaningfully collapse.
//   - Collapse: a sample below Fraction (default 0.5) of the baseline. The
//     baseline is then frozen at its value before the collapse, and samples
//     taken during the collapse never enter it, so how much history exists
//     has no bearing on how long the warning lasts.
//   - Recovery: a sample at or above Fraction of the frozen baseline.
//   - Acceptance: a collapse that has lasted Window is accepted as the
//     network's real size. Its samples become the new baseline. Window is an
//     absolute time and must exceed the reconciler's stale_after with margin
//     (config validation enforces 6 hours), so every device the collector
//     stopped reporting has already gone stale, and been held, by then.
//   - Unreachable: a cycle that could not read its devices. It lasts until
//     the next successful cycle and is never accepted: an unreadable
//     controller says nothing about the network.
//
// While a collector is collapsed or unreachable, and for StaleAfter after it
// recovers, a device that only it had seen is not reported offline (Holds).
// The recovery grace gives every device a full stale window to be reported
// again before its absence is read. On acceptance the hold ends at once, and
// the alert engine reports the devices still missing as one summary.
//
// No device is held for longer than Window from when it was last seen. A
// device that went missing when the trouble began is held until the window
// from the start of the trouble, and a collector that keeps failing and
// recovering cannot stretch that: neither a recovery nor new trouble moves
// the device's last sighting. At the bound the device is reported offline,
// in one summary with the others released at the same time.
//
// A partial read (one hypervisor node down, one DNS source failing) is not an
// outage. The collector names the devices the unread parts returned last time
// (collector.Parts), and only those are held, under the same bound.
//
// The tracker's clock never runs backward: a clock set back is absorbed, so
// it can extend neither a grace nor a hold.
//
// Samples, failed cycles included, are stored, so all of this survives a
// restart: the state is replayed from them on Load. The unread parts of a
// partial read are stored too, each subject with when it was first unread,
// so the devices they hold stay held to the same bound across a restart.
// Until a restarted collector has read every part once, it reports a partial
// read as a failed cycle.
package health

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/redact"
)

// Defaults for Params.
const (
	DefaultFraction   = 0.5
	DefaultWindow     = 48 * time.Hour
	DefaultMinCycles  = 6
	DefaultStaleAfter = 24 * time.Hour
	// MinWindowMargin is how much longer than stale_after the window must be.
	MinWindowMargin = 6 * time.Hour
	// MinBaseline is the smallest baseline the warning arms at.
	MinBaseline = 4
	// maxSamples bounds one collector's stored history (two windows). At a
	// one-minute poll that is 5,760 samples; the oldest beyond the cap go
	// first.
	maxSamples = 6000
	// failedCount marks a stored sample as a cycle that could not read its
	// devices.
	failedCount = -1
)

// Params tune collector health.
type Params struct {
	Fraction   float64       // a cycle below this fraction of the baseline is a collapse
	Window     time.Duration // baseline lookback, and how long a collapse lasts before it is accepted
	MinCycles  int           // earlier samples needed before the warning arms
	StaleAfter time.Duration // the reconciler's stale_after: the grace after a recovery
}

func (p Params) normalized() Params {
	if p.Fraction <= 0 || p.Fraction > 1 {
		p.Fraction = DefaultFraction
	}
	if p.StaleAfter <= 0 {
		p.StaleAfter = DefaultStaleAfter
	}
	if p.Window <= 0 {
		p.Window = DefaultWindow
	}
	// Config validation refuses a shorter window; this keeps a caller that
	// skipped validation from accepting a collapse before its devices are
	// even stale.
	if p.Window < p.StaleAfter+MinWindowMargin {
		p.Window = 2 * p.StaleAfter
	}
	if p.MinCycles <= 0 {
		p.MinCycles = DefaultMinCycles
	}
	return p
}

// Store is the persistence the tracker needs.
type Store interface {
	AppendCollectorSample(ctx context.Context, s entity.CollectorSample) error
	ListCollectorSamples(ctx context.Context, since time.Time) ([]entity.CollectorSample, error)
	PruneCollectorSamples(ctx context.Context, before time.Time) error
	// The unread parts of a partial read are kept in the settings table, one
	// row per collector, written only when they change.
	SettingGet(ctx context.Context, key string) (value string, ok bool, err error)
	SettingSet(ctx context.Context, key, value string, isSecret bool) error
}

// unreadKey is the settings row holding a collector's unread subjects, each
// with when it was first unread.
func unreadKey(collector string) string { return "health_unread:" + collector }

// States of a collector.
const (
	StateLearning    = "learning"    // not enough history yet to judge
	StateOK          = "ok"          // the newest cycle is in line with the baseline
	StateCollapsed   = "collapsed"   // the newest cycle is far below the baseline
	StateUnreachable = "unreachable" // the newest cycle could not read its devices
)

// Collector is one collector's health, as the API reports it.
type Collector struct {
	Name      string     `json:"name"`
	State     string     `json:"state"`
	LastCount int        `json:"last_count"`
	LastAt    time.Time  `json:"last_at"`
	Baseline  float64    `json:"baseline"`  // median of the earlier healthy samples; frozen during a collapse
	Threshold float64    `json:"threshold"` // a cycle below this is a collapse
	Samples   int        `json:"samples"`   // healthy samples in the baseline
	Since     *time.Time `json:"since,omitempty"`
	// HoldingOffline is true while devices only this collector saw are not
	// reported offline: collapsed, unreachable, or in the grace after a
	// recovery.
	HoldingOffline bool       `json:"holding_offline"`
	HoldUntil      *time.Time `json:"hold_until,omitempty"` // end of the grace after a recovery
	// Unread is how many devices from parts of the last read that failed are
	// held (a partial read).
	Unread int    `json:"unread,omitempty"`
	Error  string `json:"error,omitempty"` // why the last cycle failed
	Reason string `json:"reason"`          // plain sentence for the interface
}

// series is one collector's history and the state it leads to.
type series struct {
	samples []entity.CollectorSample // stored history, oldest first
	base    []entity.CollectorSample // healthy samples eligible for the baseline

	last      entity.CollectorSample // newest successful sample
	failing   bool
	failSince time.Time
	failErr   string

	collapsed bool
	since     time.Time // first collapsed sample
	frozen    float64   // the baseline when the collapse began
	during    []entity.CollectorSample

	released time.Time // last recovery from a collapse or an outage
	accepted time.Time // last accepted collapse
	// restore is the baseline before the last accepted collapse. If the
	// count returns to it, the acceptance was wrong: the accepted samples are
	// dropped and the baseline is learned again from the return.
	restore float64
	// partial maps each subject of an unread part to when it was first unread.
	partial map[string]time.Time

	// good holds the times of the last two full samples: healthy, and at or
	// above the baseline. When trouble begins, boundary is set to the earlier
	// one: a device last seen before it was missing from a full cycle
	// already, so its absence is real evidence and is never held. A cycle
	// merely above the collapse threshold is not full, so the devices a
	// gradual decline drops before it crosses the threshold stay held.
	good     [2]time.Time
	boundary time.Time

	// Flapping (2.0 B2). transitions holds the times of the recent changes
	// the history would record; enough of them inside flapWindow make the
	// collector flapping, which is recorded once, and its changes are not
	// recorded again until none has happened for steadyAfter.
	transitions []time.Time
	flapping    bool
	lastFlap    time.Time
}

// Flapping thresholds. A collector that fails every other poll changed state
// on every poll: at a five-minute poll that was 288 history rows a day, and a
// top-bar sentence of 144 warnings. flapCount changes inside flapWindow are
// one flapping event instead; once a collector has gone steadyAfter without
// a change, one more event says it is steady and in which state.
const (
	flapCount   = 4
	flapWindow  = 2 * time.Hour
	steadyAfter = time.Hour
)

// coalesce turns the transition this sample caused (possibly none) into the
// one the history records, if any, so a flapping collector writes two events
// rather than one per poll.
func (s *series) coalesce(event string, at time.Time) string {
	if s.flapping {
		if event != "" {
			s.lastFlap = at
			return ""
		}
		if elapsed(at, s.lastFlap) < steadyAfter {
			return ""
		}
		s.flapping, s.transitions = false, nil
		return eventSteady
	}
	if event == "" {
		return ""
	}
	cut := at.Add(-flapWindow)
	s.transitions = slices.DeleteFunc(append(s.transitions, at), func(t time.Time) bool { return t.Before(cut) })
	if len(s.transitions) >= flapCount {
		s.flapping, s.lastFlap = true, at
		return eventFlapping
	}
	return event
}

// The coalesced transitions, as coalesce names them.
const (
	eventFlapping = "flapping"
	eventSteady   = "steady"
)

// troubled reports whether the collector is holding at t: collapsed,
// unreachable, or in the grace after a recovery.
func (s *series) troubled(t time.Time, p Params) bool {
	return s.failing || s.collapsed || (!s.released.IsZero() && elapsed(t, s.released) < p.StaleAfter)
}

// holding is troubled as seen at now: a collapse that has lasted the window
// is accepted even if no sample has said so yet.
func (s *series) holding(now time.Time, p Params) bool {
	if s.collapsed && elapsed(now, s.since) >= p.Window {
		return false
	}
	return s.troubled(now, p)
}

// holds reports whether the series holds the offline report of a device last
// seen at lastSeen with the given subjects. Whatever the state, no device is
// held past Window from its last sighting.
func (s *series) holds(now, lastSeen time.Time, subjects []string, p Params) bool {
	if elapsed(now, lastSeen) >= p.Window {
		return false
	}
	if s.holding(now, p) && lastSeen.After(s.boundary) {
		return true
	}
	for _, sub := range subjects {
		if _, ok := s.partial[sub]; ok {
			return true
		}
	}
	return false
}

// unread counts the partial-read subjects still within the bound at now.
func (s *series) unread(now time.Time, p Params) int {
	n := 0
	for _, since := range s.partial {
		if elapsed(now, since) < p.Window {
			n++
		}
	}
	return n
}

// elapsed is t minus from, never negative.
func elapsed(t, from time.Time) time.Duration {
	return max(t.Sub(from), 0)
}

// healthy adds x to the baseline; full marks it as a complete cycle.
func (s *series) healthy(x entity.CollectorSample, full bool) {
	s.base = append(s.base, x)
	if full {
		s.good = [2]time.Time{s.good[1], x.At}
	}
}

// trouble marks the start of a collapse or an outage at t.
func (s *series) trouble(t time.Time, p Params) {
	if !s.troubled(t, p) {
		s.boundary = s.good[0]
	}
}

// step advances the state by one sample and names the transition, if any.
func (s *series) step(x entity.CollectorSample, p Params) string {
	if x.Count < 0 {
		if s.failing {
			return ""
		}
		s.trouble(x.At, p)
		s.failing, s.failSince = true, x.At
		return StateUnreachable
	}
	event := ""
	if s.failing {
		s.failing, s.failErr = false, ""
		s.released = x.At
		event = "reachable"
	}
	s.last = x
	if s.collapsed {
		if float64(x.Count) >= s.frozen*p.Fraction {
			s.collapsed, s.during = false, nil
			s.released = x.At
			s.healthy(x, float64(x.Count) >= s.frozen)
			return "recovered"
		}
		s.during = append(s.during, x)
		if x.At.Sub(s.since) >= p.Window {
			s.collapsed = false
			s.accepted = x.At
			s.released = time.Time{}
			s.restore = s.frozen
			s.base, s.during = s.during, nil
			s.good = [2]time.Time{s.base[max(len(s.base)-2, 0)].At, x.At}
			return "accepted"
		}
		return event
	}
	if s.restore > 0 {
		switch {
		case elapsed(x.At, s.accepted) >= p.Window:
			s.restore = 0
		case float64(x.Count) >= s.restore*p.Fraction:
			// The network came back: the smaller size was not real after
			// all. Learn the baseline again from here, so a second drop is
			// a collapse like the first.
			s.base, s.restore = nil, 0
		}
	}
	prior := s.window(x.At, p)
	full := true
	if len(prior) >= p.MinCycles {
		med := median(prior)
		if med >= MinBaseline && float64(x.Count) < med*p.Fraction {
			s.trouble(x.At, p)
			s.collapsed, s.since, s.frozen = true, x.At, med
			s.during = []entity.CollectorSample{x}
			return StateCollapsed
		}
		full = float64(x.Count) >= med
	}
	s.healthy(x, full)
	if cut := x.At.Add(-p.Window); len(s.base) > 0 && s.base[0].At.Before(cut) {
		i := 0
		for i < len(s.base) && s.base[i].At.Before(cut) {
			i++
		}
		s.base = slices.Clone(s.base[i:])
	}
	return event
}

// window returns the counts of the healthy samples in [at-Window, at).
func (s *series) window(at time.Time, p Params) []int {
	cut := at.Add(-p.Window)
	var out []int
	for _, b := range s.base {
		if !b.At.Before(cut) && b.At.Before(at) {
			out = append(out, b.Count)
		}
	}
	return out
}

// view judges the collector at now.
func (s *series) view(name string, now time.Time, p Params) (c Collector) {
	c = Collector{Name: name, State: StateLearning, LastCount: s.last.Count, LastAt: s.last.At}
	if n := s.unread(now, p); n > 0 {
		defer func() {
			c.HoldingOffline, c.Unread = true, n
			c.Reason += fmt.Sprintf(" Part of its last read failed; the %d devices that part reported before are not marked offline while it lasts.", n)
		}()
	}
	if s.collapsed && elapsed(now, s.since) >= p.Window {
		// A collapsed collector that has stopped reporting: the collapse is
		// accepted at the end of the window like any other.
		c.State = StateOK
		c.Reason = fmt.Sprintf("Reported %d devices against a usual %s for longer than %s; that is now taken as the network's size.",
			s.last.Count, fmtCount(s.frozen), fmtDur(p.Window))
		return c
	}
	switch {
	case s.failing:
		since := s.failSince
		c.State, c.Since, c.Error, c.HoldingOffline = StateUnreachable, &since, s.failErr, true
		c.Reason = "Could not be read since " + since.UTC().Format(time.RFC3339) +
			". Devices only it reports are not marked offline until it can be read again."
	case s.collapsed:
		since := s.since
		accept := s.since.Add(p.Window)
		c.State, c.Since, c.HoldingOffline = StateCollapsed, &since, true
		c.Baseline, c.Threshold = s.frozen, s.frozen*p.Fraction
		c.Reason = fmt.Sprintf("Reported %d devices against a usual %s. Devices it stopped reporting are not marked offline while this lasts. "+
			"If the count is still low at %s, it is taken as the network's real size and those devices are reported offline together.",
			s.last.Count, fmtCount(s.frozen), accept.UTC().Format(time.RFC3339))
	default:
		if c.LastAt.IsZero() {
			c.Reason = "No cycle has completed yet."
			break
		}
		prior := s.window(s.last.At, p)
		c.Samples = len(prior)
		if len(prior) < p.MinCycles {
			c.Reason = fmt.Sprintf("Learning this collector's usual size: %d of %d cycles recorded.", len(prior), p.MinCycles)
			break
		}
		c.State = StateOK
		c.Baseline = median(prior)
		c.Threshold = c.Baseline * p.Fraction
		if c.Baseline < MinBaseline {
			c.Reason = fmt.Sprintf("Usually reports %s devices, too few to judge a collapse.", fmtCount(c.Baseline))
		} else {
			c.Reason = fmt.Sprintf("Reported %d devices; usually %s.", c.LastCount, fmtCount(c.Baseline))
		}
	}
	if !c.HoldingOffline && !s.released.IsZero() && elapsed(now, s.released) < p.StaleAfter {
		until := s.released.Add(p.StaleAfter)
		c.HoldingOffline, c.HoldUntil = true, &until
		c.Reason += " It recovered recently: devices it has not reported again have until " +
			until.UTC().Format(time.RFC3339) + " before they are marked offline."
	}
	return c
}

// Tracker holds each collector's recent cycles.
type Tracker struct {
	mu      sync.Mutex
	st      Store
	p       Params
	log     *slog.Logger
	now     func() time.Time
	series  map[string]*series
	watched map[string]bool // configured collectors; empty means all
	latest  time.Time       // newest reading of the clock, after skew
	skew    time.Duration   // how far the clock has been set back, absorbed
	events  func(context.Context, []entity.Event) error
}

// SetEventLog makes each change of a collector's health an event in the
// change history (2.0 U4): a collapse, an outage, a partial read beginning,
// a recovery and an accepted collapse. Replaying stored samples on Load
// records nothing. Nil records nothing.
func (t *Tracker) SetEventLog(fn func(context.Context, []entity.Event) error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.events = fn
}

// clock reads the time, never earlier than the last reading: a clock set back
// is absorbed into skew. Call with t.mu held.
func (t *Tracker) clock() time.Time {
	now := t.now().UTC().Add(t.skew)
	if now.Before(t.latest) {
		t.skew += t.latest.Sub(now)
		now = t.latest
	}
	t.latest = now
	return now
}

// New returns a tracker. Call Load before the collectors start.
func New(st Store, p Params, log *slog.Logger) *Tracker {
	if log == nil {
		log = slog.Default()
	}
	return &Tracker{st: st, p: p.normalized(), log: log, now: time.Now,
		series: map[string]*series{}, watched: map[string]bool{}}
}

// SetClock replaces the time source. Tests use it; call before Load.
func (t *Tracker) SetClock(now func() time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.now = now
}

// Params returns the effective parameters.
func (t *Tracker) Params() Params { return t.p }

// Watch names the collectors this process runs. Stored history from a
// collector no longer configured is then ignored: it can neither hold
// devices nor show a warning.
func (t *Tracker) Watch(names ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, n := range names {
		t.watched[n] = true
	}
}

// retention is how much history the state needs: a collapse can last a
// window, and its baseline looks back another.
func (t *Tracker) retention() time.Duration { return 2 * t.p.Window }

// Load replays the stored samples.
func (t *Tracker) Load(ctx context.Context) error {
	samples, err := t.st.ListCollectorSamples(ctx, t.now().Add(-t.retention()))
	if err != nil {
		return fmt.Errorf("health: load samples: %w", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.series = map[string]*series{}
	for _, x := range samples {
		s := t.series[x.Collector]
		if s == nil {
			s = &series{}
			t.series[x.Collector] = s
		}
		s.samples = append(s.samples, x)
		s.step(x, t.p)
		if x.At.After(t.latest) {
			t.latest = x.At
		}
	}
	// The unread parts of a partial read (2.0 B1). Without them a restart in
	// the middle of a long partial failure would release those devices
	// early: the restarted collector reports a failed cycle, and the partial
	// samples before it count as full ones.
	for name, s := range t.series {
		v, ok, err := t.st.SettingGet(ctx, unreadKey(name))
		if err != nil {
			return fmt.Errorf("health: load unread parts: %w", err)
		}
		if !ok || v == "" {
			continue
		}
		var partial map[string]time.Time
		if err := json.Unmarshal([]byte(v), &partial); err != nil {
			t.log.Warn("collector health: unread parts not restored", "collector", name, "err", err)
			continue
		}
		if len(partial) > 0 {
			s.partial = partial
		}
	}
	for name, s := range t.series {
		v, ok, err := t.st.SettingGet(ctx, flapKey(name))
		if err != nil {
			return fmt.Errorf("health: load flapping state: %w", err)
		}
		if !ok || v == "" {
			continue
		}
		var f flapState
		if err := json.Unmarshal([]byte(v), &f); err != nil {
			t.log.Warn("collector health: flapping state not restored", "collector", name, "err", err)
			continue
		}
		s.flapping, s.lastFlap, s.transitions = f.Flapping, f.LastFlap, f.Transitions
	}
	return nil
}

// flapKey is the settings row holding a collector's flapping state.
func flapKey(collector string) string { return "health_flap:" + collector }

// flapState is what coalesce keeps, as stored under flapKey.
type flapState struct {
	Flapping    bool        `json:"flapping,omitempty"`
	LastFlap    time.Time   `json:"last_flap,omitzero"`
	Transitions []time.Time `json:"transitions,omitempty"`
}

func (s *series) flapState() flapState {
	return flapState{Flapping: s.flapping, LastFlap: s.lastFlap, Transitions: slices.Clone(s.transitions)}
}

func (f flapState) equal(g flapState) bool {
	return f.Flapping == g.Flapping && f.LastFlap.Equal(g.LastFlap) && slices.EqualFunc(f.Transitions, g.Transitions, time.Time.Equal)
}

// Observe is a collector.CycleObserver. A completed cycle records its device
// count; a failed one records a cycle that could not read them. A partial
// read records its count, the unread parts included at their last size, and
// holds the devices of the unread parts.
func (t *Tracker) Observe(name string, c collector.Cycle) {
	switch {
	case c.Err == nil:
		t.record(context.Background(), name, c.Devices, nil, nil)
	case c.Partial:
		unread := c.Unread
		if unread == nil {
			unread = []string{}
		}
		t.record(context.Background(), name, c.Devices, c.Err, unread)
	default:
		t.record(context.Background(), name, failedCount, c.Err, nil)
	}
}

// Record adds one completed cycle.
func (t *Tracker) Record(ctx context.Context, name string, count int) {
	t.record(ctx, name, count, nil, nil)
}

// Fail records a cycle that could not read its devices.
func (t *Tracker) Fail(ctx context.Context, name string, err error) {
	t.record(ctx, name, failedCount, err, nil)
}

// record adds one sample. unread is non-nil for a partial read.
func (t *Tracker) record(ctx context.Context, name string, count int, cause error, unread []string) {
	// A collector's error is kept, shown and written to the change history
	// without the credentials a URL in it may carry (2.0 U6).
	cause = redact.Error(cause)
	t.mu.Lock()
	now := t.clock()
	t.mu.Unlock()
	x := entity.CollectorSample{Collector: name, At: now, Count: count}
	if err := t.st.AppendCollectorSample(ctx, x); err != nil {
		t.log.Warn("collector health: sample not stored", "collector", name, "err", err)
	}
	if err := t.st.PruneCollectorSamples(ctx, now.Add(-t.retention())); err != nil {
		t.log.Debug("collector health: prune failed", "err", err)
	}

	t.mu.Lock()
	s := t.series[name]
	if s == nil {
		s = &series{}
		t.series[name] = s
	}
	s.samples = append(s.samples, x)
	if n := len(s.samples); n > maxSamples {
		s.samples = slices.Clone(s.samples[n-maxSamples:])
	}
	event := s.step(x, t.p)
	if cause != nil {
		s.failErr = cause.Error()
	}
	before := s.partial
	switch {
	case unread != nil:
		next := make(map[string]time.Time, len(unread))
		for _, sub := range unread {
			since, ok := s.partial[sub]
			if !ok {
				since = now
			}
			next[sub] = since
		}
		s.partial = next
		if len(unread) > 0 {
			event = "partial"
		}
	case count >= 0:
		s.partial = nil // a full read vouches for every part again
	}
	var save []byte
	changed := !maps.Equal(before, s.partial)
	if changed {
		save, _ = json.Marshal(s.partial)
	}
	frozen := s.frozen
	logEvents := t.events
	if event == "partial" && len(before) > 0 {
		event = "" // already partial: the history has it
	}
	flapBefore := s.flapState()
	event = s.coalesce(event, now)
	flapAfter := s.flapState()
	steadyIn := StateOK
	switch {
	case s.failing:
		steadyIn = StateUnreachable
	case s.collapsed:
		steadyIn = StateCollapsed
	}
	t.mu.Unlock()
	if changed {
		if len(save) == 0 || string(save) == "null" {
			save = nil
		}
		if err := t.st.SettingSet(ctx, unreadKey(name), string(save), false); err != nil {
			t.log.Warn("collector health: unread parts not stored", "collector", name, "err", err)
		}
	}
	// Flapping is kept across restarts like the unread parts: a restart
	// mid-flap, or a daemon that keeps crashing, would otherwise start
	// counting again and write a row per change (2.0 B2).
	if !flapBefore.equal(flapAfter) {
		v := ""
		if flapAfter.Flapping || len(flapAfter.Transitions) > 0 {
			b, _ := json.Marshal(flapAfter)
			v = string(b)
		}
		if err := t.st.SettingSet(ctx, flapKey(name), v, false); err != nil {
			t.log.Warn("collector health: flapping state not stored", "collector", name, "err", err)
		}
	}

	if ev, ok := healthEvent(name, event, count, frozen, len(unread), cause, steadyIn, now); ok && logEvents != nil {
		if err := logEvents(ctx, []entity.Event{ev}); err != nil {
			t.log.Warn("collector health: change not recorded in the history", "collector", name, "err", err)
		}
	}

	switch event {
	case StateCollapsed:
		t.log.Warn("collector result count collapsed; devices it stopped reporting are not marked offline",
			"collector", name, "count", count, "baseline", frozen)
	case StateUnreachable:
		t.log.Warn("collector unreachable; devices only it reports are not marked offline", "collector", name, "err", cause)
	case "partial":
		t.log.Warn("collector read only in part; devices the unread part reported are not marked offline",
			"collector", name, "unread", len(unread), "err", cause)
	case "recovered", "reachable":
		t.log.Info("collector recovered; devices it has not reported again get a full stale window",
			"collector", name, "count", count, "grace", t.p.StaleAfter)
	case "accepted":
		t.log.Warn("collector collapse lasted the full window; the smaller count is now its baseline",
			"collector", name, "count", count, "window", t.p.Window)
	case eventFlapping:
		t.log.Warn("collector is flapping; its changes are not recorded one by one until it is steady",
			"collector", name, "changes", flapCount, "within", flapWindow)
	case eventSteady:
		t.log.Info("collector is steady again", "collector", name, "state", steadyIn)
	}
}

// healthEvent is the change-history row for a transition of one collector.
// steadyIn is the state a collector that stopped flapping settled in.
func healthEvent(name, transition string, count int, baseline float64, unread int, cause error, steadyIn string, at time.Time) (entity.Event, bool) {
	ev := entity.Event{At: at, Target: name}
	switch transition {
	case StateCollapsed:
		ev.Kind = entity.EventCollectorCollapsed
		ev.Old, ev.New = fmtCount(baseline), strconv.Itoa(count)
		ev.Message = fmt.Sprintf("%s reported %d devices, usually %s. Devices it stopped reporting are not marked offline.", name, count, fmtCount(baseline))
	case StateUnreachable:
		ev.Kind = entity.EventCollectorUnreachable
		ev.Message = fmt.Sprintf("%s could not be read. Devices only it reports are not marked offline.", name)
		if cause != nil {
			ev.New = cause.Error()
		}
	case "partial":
		ev.Kind = entity.EventCollectorPartial
		ev.New = strconv.Itoa(unread)
		ev.Message = fmt.Sprintf("%s was read only in part. Devices the unread part reported are not marked offline.", name)
	case "recovered", "reachable":
		ev.Kind = entity.EventCollectorRecovered
		ev.New = strconv.Itoa(count)
		ev.Message = fmt.Sprintf("%s recovered and reported %d devices.", name, count)
	case "accepted":
		ev.Kind = entity.EventCollectorAccepted
		ev.New = strconv.Itoa(count)
		ev.Message = fmt.Sprintf("%s has reported about %d devices for the whole window, so that is now its usual count. Devices it stopped reporting and that are still gone are reported offline together.", name, count)
	case eventFlapping:
		ev.Kind = entity.EventCollectorFlapping
		ev.New = strconv.Itoa(flapCount)
		ev.Message = fmt.Sprintf("%s keeps failing and recovering (%d changes in %s). Its changes are not listed one by one until it is steady.", name, flapCount, fmtDur(flapWindow))
	case eventSteady:
		ev.Kind = entity.EventCollectorSteady
		ev.New = steadyIn
		switch steadyIn {
		case StateUnreachable:
			ev.Message = fmt.Sprintf("%s stopped flapping and still cannot be read. Devices only it reports are not marked offline.", name)
		case StateCollapsed:
			ev.Message = fmt.Sprintf("%s stopped flapping and still reports fewer devices than usual. Devices it stopped reporting are not marked offline.", name)
		default:
			ev.Message = fmt.Sprintf("%s stopped flapping and reported %d devices.", name, count)
		}
	default:
		return entity.Event{}, false
	}
	return ev, true
}

func (t *Tracker) counts(name string) bool {
	return len(t.watched) == 0 || t.watched[name]
}

// Collapsed reports whether a collector is in collapse now.
func (t *Tracker) Collapsed(name string) bool {
	return t.State(name).State == StateCollapsed
}

// State returns one collector's health now.
func (t *Tracker) State(name string) Collector {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.series[name]
	if s == nil || !t.counts(name) {
		return Collector{Name: name, State: StateLearning}
	}
	return s.view(name, t.clock(), t.p)
}

// holdsFor reports whether a collector is holding the offline report of a
// device last seen at lastSeen with the given subjects: either the collector
// is holding and the device was seen after its last full cycle before the
// trouble began, or one of the subjects came from a part it could not read.
// Either way the hold ends Window after the trouble began or the device was
// last seen, whichever is later.
func (t *Tracker) holdsFor(name string, lastSeen time.Time, subjects []string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.series[name]
	if s == nil || !t.counts(name) {
		return false
	}
	return s.holds(t.clock(), lastSeen, subjects, t.p)
}

// AnyHolding reports whether any collector is holding offline reports now.
func (t *Tracker) AnyHolding() bool {
	for _, c := range t.States() {
		if c.HoldingOffline {
			return true
		}
	}
	return false
}

// States returns every configured collector with history, by name.
func (t *Tracker) States() []Collector {
	t.mu.Lock()
	defer t.mu.Unlock()
	names := make([]string, 0, len(t.series))
	for name := range t.series {
		if t.counts(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	now := t.clock()
	out := make([]Collector, 0, len(names))
	for _, name := range names {
		out = append(out, t.series[name].view(name, now, t.p))
	}
	return out
}

func median(xs []int) float64 {
	s := slices.Clone(xs)
	slices.Sort(s)
	n := len(s)
	if n%2 == 1 {
		return float64(s[n/2])
	}
	return float64(s[n/2-1]+s[n/2]) / 2
}

func fmtCount(f float64) string {
	if f == float64(int(f)) {
		return fmt.Sprintf("%d", int(f))
	}
	return fmt.Sprintf("%.1f", f)
}

func fmtDur(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	}
	return d.String()
}

// SubjectLookup returns the collectors that wrote about any of subjects at or
// after since (store.CoverageStore.CollectorsForSubjects).
type SubjectLookup func(ctx context.Context, subjects []string, since time.Time) ([]string, error)

// notPresence are collector ids whose observations say nothing about whether
// a device is on the network: operator edits, the reconciler's own marks, and
// enrichment of evidence already held.
var notPresence = map[string]bool{"api": true, "reconcile": true, "fingerbank": true}

// Holds reports whether a host's going offline must be held back: every
// collector that saw the host in the window before it was last seen is
// holding (collapsed, unreachable, or in its grace after recovering). A host
// something healthy also saw is not held; its absence there is real evidence.
// An error holds nothing: a missed hold is the 1.x behavior, not a new
// failure.
func (t *Tracker) Holds(ctx context.Context, lookup SubjectLookup, snap entity.Snapshot, h entity.Host) bool {
	if lookup == nil || !t.AnyHolding() {
		return false
	}
	subjects := append(snap.SubjectsForHost(h.ID), h.StableID)
	since := h.LastSeen.Add(-t.p.Window)
	ids, err := lookup(ctx, subjects, since)
	if err != nil {
		t.log.Warn("collector health: presence lookup failed; offline not held", "stable_id", h.StableID, "err", err)
		return false
	}
	presence := 0
	for _, id := range ids {
		if notPresence[id] {
			continue
		}
		presence++
		if !t.holdsFor(id, h.LastSeen, subjects) {
			return false
		}
	}
	return presence > 0
}
