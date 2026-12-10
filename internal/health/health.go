// Package health watches each collector's result count for a collapse (2.0
// E6): a controller that suddenly reports 3 clients instead of 50 is a broken
// controller, not 47 devices leaving.
//
// Each collector that runs in cycles (the controller and hypervisor pollers,
// the lease and DNS readers, the active sweep) reports how many devices a
// completed cycle returned. A cycle that failed reports nothing; that is an
// unreachable collector, shown as such, not a small one.
//
//   - Baseline: the median of the collector's samples from the last Window
//     (default 48 hours), not counting the newest.
//   - Armed: once there are at least MinCycles earlier samples (default 6) and
//     the baseline is at least MinBaseline devices. A collector that has only
//     ever seen two devices cannot meaningfully collapse.
//   - Collapse: the newest sample is below Fraction (default 0.5) of the
//     baseline. Recovery is the first sample at or above it.
//   - A network that really shrinks re-baselines. Collapsed samples stay in
//     the window, so once they are more than half of it (about Window/2 of
//     sustained low counts, 24 hours by default) the median is the new size
//     and the warning clears. Until then the warning stands, which is the
//     point: the operator is told, and absence is not read as departure.
//
// Samples are stored, so the baseline and any collapse survive a restart.
// While a collector is in collapse, a host whose only recent evidence of
// presence came from collapsed collectors is not reported offline (Holds).
package health

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// Defaults for Params.
const (
	DefaultFraction  = 0.5
	DefaultWindow    = 48 * time.Hour
	DefaultMinCycles = 6
	// MinBaseline is the smallest baseline the warning arms at.
	MinBaseline = 4
	// maxSamples bounds one collector's history. At a one-minute poll a
	// 48-hour window holds 2,880 samples; the oldest beyond the cap go first.
	maxSamples = 5000
)

// Params tune the collapse warning.
type Params struct {
	Fraction  float64       // a cycle below this fraction of the baseline is a collapse
	Window    time.Duration // how far back the baseline looks
	MinCycles int           // earlier samples needed before the warning arms
}

func (p Params) normalized() Params {
	if p.Fraction <= 0 || p.Fraction > 1 {
		p.Fraction = DefaultFraction
	}
	if p.Window <= 0 {
		p.Window = DefaultWindow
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
}

// States of a collector.
const (
	StateLearning  = "learning"  // not enough history yet to judge
	StateOK        = "ok"        // the newest cycle is in line with the baseline
	StateCollapsed = "collapsed" // the newest cycle is far below the baseline
)

// Collector is one collector's health, as the API reports it.
type Collector struct {
	Name      string    `json:"name"`
	State     string    `json:"state"`
	LastCount int       `json:"last_count"`
	LastAt    time.Time `json:"last_at"`
	Baseline  float64   `json:"baseline"`  // median of the earlier samples in the window
	Threshold float64   `json:"threshold"` // a cycle below this is a collapse
	Samples   int       `json:"samples"`   // earlier samples in the window
	Reason    string    `json:"reason"`    // plain sentence for the interface
}

// Tracker holds each collector's recent cycle counts.
type Tracker struct {
	mu     sync.Mutex
	st     Store
	p      Params
	log    *slog.Logger
	now    func() time.Time
	series map[string][]entity.CollectorSample
	warned map[string]bool // collapsed at the last sample, for logging the transition
}

// New returns a tracker. Call Load before the collectors start.
func New(st Store, p Params, log *slog.Logger) *Tracker {
	if log == nil {
		log = slog.Default()
	}
	return &Tracker{st: st, p: p.normalized(), log: log, now: time.Now,
		series: map[string][]entity.CollectorSample{}, warned: map[string]bool{}}
}

// Params returns the effective parameters.
func (t *Tracker) Params() Params { return t.p }

// Load reads the stored samples inside the window.
func (t *Tracker) Load(ctx context.Context) error {
	samples, err := t.st.ListCollectorSamples(ctx, t.now().Add(-t.p.Window))
	if err != nil {
		return fmt.Errorf("health: load samples: %w", err)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.series = map[string][]entity.CollectorSample{}
	for _, s := range samples {
		t.series[s.Collector] = append(t.series[s.Collector], s)
	}
	for name := range t.series {
		t.warned[name] = t.evaluate(name).State == StateCollapsed
	}
	return nil
}

// Record adds one completed cycle for a collector, stores it, and logs a
// collapse or a recovery when the state changes. A storage failure is logged;
// the in-memory history still updates.
func (t *Tracker) Record(ctx context.Context, name string, count int) {
	now := t.now().UTC()
	s := entity.CollectorSample{Collector: name, At: now, Count: count}
	if err := t.st.AppendCollectorSample(ctx, s); err != nil {
		t.log.Warn("collector health: sample not stored", "collector", name, "err", err)
	}
	if err := t.st.PruneCollectorSamples(ctx, now.Add(-t.p.Window)); err != nil {
		t.log.Debug("collector health: prune failed", "err", err)
	}

	t.mu.Lock()
	t.series[name] = append(t.series[name], s)
	if n := len(t.series[name]); n > maxSamples {
		t.series[name] = slices.Clone(t.series[name][n-maxSamples:])
	}
	c := t.evaluate(name)
	was := t.warned[name]
	t.warned[name] = c.State == StateCollapsed
	t.mu.Unlock()

	switch {
	case c.State == StateCollapsed && !was:
		t.log.Warn("collector result count collapsed; absence it implies is not read as devices leaving",
			"collector", name, "count", count, "baseline", c.Baseline, "threshold", c.Threshold)
	case c.State != StateCollapsed && was:
		t.log.Info("collector result count recovered", "collector", name, "count", count, "baseline", c.Baseline)
	}
}

// Collapsed reports whether a collector is in collapse now.
func (t *Tracker) Collapsed(name string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.evaluate(name).State == StateCollapsed
}

// AnyCollapsed reports whether any collector is in collapse now.
func (t *Tracker) AnyCollapsed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for name := range t.series {
		if t.evaluate(name).State == StateCollapsed {
			return true
		}
	}
	return false
}

// States returns every collector with samples in the window, by name.
func (t *Tracker) States() []Collector {
	t.mu.Lock()
	defer t.mu.Unlock()
	names := make([]string, 0, len(t.series))
	for name := range t.series {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Collector, 0, len(names))
	for _, name := range names {
		if c := t.evaluate(name); !c.LastAt.IsZero() {
			out = append(out, c)
		}
	}
	return out
}

// evaluate judges a collector's newest sample against the median of the
// earlier samples in the window. Caller holds t.mu.
func (t *Tracker) evaluate(name string) Collector {
	c := Collector{Name: name, State: StateLearning}
	cutoff := t.now().Add(-t.p.Window)
	var counts []int
	var last *entity.CollectorSample
	for i, s := range t.series[name] {
		if s.At.Before(cutoff) {
			continue
		}
		if last != nil {
			counts = append(counts, last.Count)
		}
		last = &t.series[name][i]
	}
	if last == nil {
		return c
	}
	c.LastCount, c.LastAt, c.Samples = last.Count, last.At, len(counts)
	if len(counts) < t.p.MinCycles {
		c.Reason = fmt.Sprintf("Learning this collector's usual size: %d of %d cycles recorded.", len(counts), t.p.MinCycles)
		return c
	}
	c.Baseline = median(counts)
	c.Threshold = c.Baseline * t.p.Fraction
	if c.Baseline < MinBaseline {
		c.State = StateOK
		c.Reason = fmt.Sprintf("Usually reports %s devices, too few to judge a collapse.", fmtCount(c.Baseline))
		return c
	}
	if float64(c.LastCount) < c.Threshold {
		c.State = StateCollapsed
		c.Reason = fmt.Sprintf("Reported %d devices against a usual %s. Devices it stopped reporting are not marked offline while this lasts. If the network really is smaller, the warning clears once the smaller count is the usual one.",
			c.LastCount, fmtCount(c.Baseline))
		return c
	}
	c.State = StateOK
	c.Reason = fmt.Sprintf("Reported %d devices; usually %s.", c.LastCount, fmtCount(c.Baseline))
	return c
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

// SubjectLookup returns the collectors that wrote about any of subjects at or
// after since (store.CoverageStore.CollectorsForSubjects).
type SubjectLookup func(ctx context.Context, subjects []string, since time.Time) ([]string, error)

// notPresence are collector ids whose observations say nothing about whether
// a device is on the network: operator edits, the reconciler's own marks, and
// enrichment of evidence already held.
var notPresence = map[string]bool{"api": true, "reconcile": true, "fingerbank": true}

// Holds reports whether a host's going offline must be held back: a collector
// is in collapse, and every collector that saw the host in the window before
// it was last seen is one of the collapsed ones. A host something healthy
// also saw is not held; its absence there is real evidence. An error holds
// nothing: a missed hold is the 1.x behavior, not a new failure.
func (t *Tracker) Holds(ctx context.Context, lookup SubjectLookup, snap entity.Snapshot, h entity.Host) bool {
	if lookup == nil || !t.AnyCollapsed() {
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
		if !t.Collapsed(id) {
			return false
		}
	}
	return presence > 0
}
