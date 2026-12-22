// Package collector defines the contract every signal source obeys. A collector
// runs as an independent goroutine and feeds the observation log through an
// observation.Sink — it never touches the entity tables (§2). Concrete
// collectors (passive sensor, active prober, UniFi poller, Fingerbank
// enrichment) land in M3+; this is the seam they plug into.
package collector

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/redact"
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
	// Warning is set while the collector cannot do something it must even
	// though its cycles otherwise work, such as reading the controller's
	// honeypot list. It outlives Success and Failure until cleared.
	Warning *Warning `json:"warning,omitempty"`
}

// Warning is one ongoing problem a healthy cycle does not show.
type Warning struct {
	ID     string    `json:"id"`
	Since  time.Time `json:"since"`            // when the problem was first seen
	Detail string    `json:"detail,omitempty"` // what went wrong, for operators; credentials removed
}

// WarnHoneypotUnread: the UniFi controller's honeypot list could not be
// read, so the last-known honeypot exclusions are being kept.
const WarnHoneypotUnread = "honeypot_list_unread"

// Reporter is implemented by collectors that publish a Status (UniFi, Fingerbank).
type Reporter interface{ Status() Status }

// Cycle is one cycle's result, as collector health sees it (2.0 E6).
type Cycle struct {
	// Devices is how many devices the cycle returned. For a partial read it
	// also counts the unread parts at the size they had when last read, so a
	// part that cannot be read does not look like the network shrinking.
	Devices int
	// Err is non-nil when the cycle could not read its devices, wholly or in
	// part.
	Err error
	// Partial marks a cycle that read some parts (a hypervisor node, a DNS
	// source) and not others. Unread then lists the subjects the unread parts
	// returned when they were last read: only those devices are held.
	Partial bool
	Unread  []string
}

// CycleObserver receives each of a collector's cycles (2.0 E6, collector
// health).
type CycleObserver func(collector string, c Cycle)

// CycleReporter is implemented by collectors that run in cycles and report
// their result counts.
type CycleReporter interface{ SetCycleObserver(CycleObserver) }

// Health is a concurrency-safe last-run tracker a collector embeds and exposes
// via Status(). It satisfies Reporter and CycleReporter.
type Health struct {
	name  string
	mu    sync.Mutex
	st    Status
	warn  *Warning
	cycle CycleObserver

	ws      WarningStore // nil: a warning's start is not kept across restarts
	cleared bool         // the stored warning was cleared in this process
}

// WarningStore keeps when a collector's warning began, so a restart (or the
// in-place restart after a settings change) does not move it. The settings
// table implements it, one row per collector.
type WarningStore interface {
	SettingGet(ctx context.Context, key string) (value string, ok bool, err error)
	SettingSet(ctx context.Context, key, value string, isSecret bool) error
}

// warningKey is the settings row holding a collector's warning: its id and
// start, or empty when there is none.
func warningKey(collector string) string { return "collector_warning:" + collector }

// PersistWarnings keeps the warning's start in ws. Call before Run.
func (h *Health) PersistWarnings(ws WarningStore) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ws = ws
}

// SetCycleObserver installs the receiver of Cycle reports. Call before Run.
func (h *Health) SetCycleObserver(fn CycleObserver) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cycle = fn
}

func (h *Health) report(c Cycle) {
	h.mu.Lock()
	fn := h.cycle
	h.mu.Unlock()
	if fn != nil {
		fn(h.name, c)
	}
}

// Cycle reports a completed cycle that returned devices devices. Report only
// cycles whose device reads succeeded: a failed read is an unreachable
// collector, not a small result.
func (h *Health) Cycle(devices int) { h.report(Cycle{Devices: devices}) }

// CycleFailed reports a cycle that could not read its devices. Collector
// health treats the collector as unreachable until its next Cycle, and holds
// back offline reports for the devices only it saw.
func (h *Health) CycleFailed(err error) {
	if err != nil {
		h.report(Cycle{Err: redact.Error(err)})
	}
}

// CyclePartial reports a cycle that read some parts and not others. Use
// Parts to compute devices and unread.
func (h *Health) CyclePartial(devices int, unread []string, err error) {
	if err != nil {
		h.report(Cycle{Devices: devices, Err: redact.Error(err), Partial: true, Unread: unread})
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
	h.st = Status{Name: h.name, State: "ok", LastRun: time.Now(), Detail: redact.Text(detail)}
}

// SetWarning records an ongoing problem. Since stays at the first time it
// was seen while the same problem continues, across restarts when a
// WarningStore is set. The warning is recorded even when the store fails;
// the error is returned for the log.
func (h *Health) SetWarning(ctx context.Context, id, detail string) error {
	h.mu.Lock()
	cur, ws := h.warn, h.ws
	h.mu.Unlock()
	w := Warning{ID: id, Since: time.Now().UTC(), Detail: redact.Text(detail)}
	var err error
	switch {
	case cur != nil && cur.ID == id:
		w.Since = cur.Since
	case ws != nil:
		var v string
		var ok bool
		if v, ok, err = ws.SettingGet(ctx, warningKey(h.name)); err == nil {
			storedID, at, _ := strings.Cut(v, " ")
			if t, perr := time.Parse(time.RFC3339Nano, at); ok && storedID == id && perr == nil {
				w.Since = t
			} else {
				err = ws.SettingSet(ctx, warningKey(h.name), id+" "+w.Since.Format(time.RFC3339Nano), false)
			}
		}
	}
	h.mu.Lock()
	h.warn = &w
	h.cleared = false
	h.mu.Unlock()
	return err
}

// ClearWarning ends the ongoing problem, if there is one, and the stored
// start with it. The store is written once per process when nothing is
// set, in case a warning was stored before a restart.
func (h *Health) ClearWarning(ctx context.Context) error {
	h.mu.Lock()
	had, ws, cleared := h.warn != nil, h.ws, h.cleared
	h.warn = nil
	h.mu.Unlock()
	if ws == nil || (!had && cleared) {
		return nil
	}
	if err := ws.SettingSet(ctx, warningKey(h.name), "", false); err != nil {
		return err
	}
	h.mu.Lock()
	h.cleared = h.warn == nil
	h.mu.Unlock()
	return nil
}

// Failure records a failed cycle. The error is stored without the
// credentials a URL in it may carry (2.0 U6).
func (h *Health) Failure(err error) {
	err = redact.Error(err)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.st = Status{Name: h.name, State: "error", LastRun: time.Now(), Err: err.Error()}
}

// Status returns the current snapshot (Reporter).
func (h *Health) Status() Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.st
	if h.warn != nil {
		w := *h.warn
		st.Warning = &w
	}
	return st
}
