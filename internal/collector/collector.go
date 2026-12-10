// Package collector defines the contract every signal source obeys. A collector
// runs as an independent goroutine and feeds the observation log through an
// observation.Sink — it never touches the entity tables (§2). Concrete
// collectors (passive sensor, active prober, UniFi poller, Fingerbank
// enrichment) land in M3+; this is the seam they plug into.
package collector

import (
	"context"
	"sync"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// Collector is a long-running signal source. Run blocks until ctx is canceled
// and must return promptly on cancellation. Per §10, a collector recovers any
// panic at its own edge — no panic crosses the goroutine boundary into the app.
type Collector interface {
	// Name identifies the collector for logging and as the basis of its
	// collector_id.
	Name() string
	// Run executes the collection loop, emitting observations via sink, until
	// ctx is canceled.
	Run(ctx context.Context, sink *observation.Sink) error
}

// Status is a collector's last-known connection/run health, surfaced in the UI.
// State is "ok" (last cycle succeeded), "error" (last cycle failed), or "idle"
// (configured but nothing conclusive has run yet).
type Status struct {
	Name    string    `json:"name"`
	State   string    `json:"state"`
	LastRun time.Time `json:"last_run,omitempty"`
	Detail  string    `json:"detail,omitempty"`
	Err     string    `json:"err,omitempty"`
}

// Reporter is implemented by collectors that publish a Status (UniFi, Fingerbank).
type Reporter interface{ Status() Status }

// CycleObserver receives a collector's completed cycles: how many devices
// each one returned (2.0 E6, the collapse warning).
type CycleObserver func(collector string, devices int)

// CycleReporter is implemented by collectors that run in cycles and report
// their result counts.
type CycleReporter interface{ SetCycleObserver(CycleObserver) }

// Health is a concurrency-safe last-run tracker a collector embeds and exposes
// via Status(). It satisfies Reporter and CycleReporter.
type Health struct {
	name  string
	mu    sync.Mutex
	st    Status
	cycle CycleObserver
}

// SetCycleObserver installs the receiver of Cycle reports. Call before Run.
func (h *Health) SetCycleObserver(fn CycleObserver) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cycle = fn
}

// Cycle reports a completed cycle that returned devices devices. Report only
// cycles whose device reads succeeded: a failed read is an unreachable
// collector, not a small result.
func (h *Health) Cycle(devices int) {
	h.mu.Lock()
	fn := h.cycle
	h.mu.Unlock()
	if fn != nil {
		fn(h.name, devices)
	}
}

// NewHealth returns a tracker in the "idle" state with an optional detail.
func NewHealth(name, detail string) *Health {
	return &Health{name: name, st: Status{Name: name, State: "idle", Detail: detail}}
}

// Success records a healthy cycle with a human-readable detail.
func (h *Health) Success(detail string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.st = Status{Name: h.name, State: "ok", LastRun: time.Now(), Detail: detail}
}

// Failure records a failed cycle.
func (h *Health) Failure(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.st = Status{Name: h.name, State: "error", LastRun: time.Now(), Err: err.Error()}
}

// Status returns the current snapshot (Reporter).
func (h *Health) Status() Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.st
}
