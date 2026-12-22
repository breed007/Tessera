package unifi

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/redact"
)

// Poller is the long-running UniFi collector. On each cycle it fetches clients,
// devices, configured networks and the honeypot configuration, maps them to
// observations, and writes them through the standard Sink. It implements
// collector.Collector and reports its connection health via the embedded
// *collector.Health (collector.Reporter).
type Poller struct {
	client   *Client
	interval time.Duration
	log      *slog.Logger
	*collector.Health

	honeypots HoneypotSync // nil: honeypots are shown but not excluded
	firstPoll chan struct{}
	firstOnce sync.Once
}

// NewPoller builds a UniFi poller from a connection config and poll interval.
func NewPoller(cfg Config, interval time.Duration, log *slog.Logger) (*Poller, error) {
	cl, err := New(cfg)
	if err != nil {
		return nil, err
	}
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	if log == nil {
		log = slog.Default()
	}
	return &Poller{client: cl, interval: interval, log: log, Health: collector.NewHealth("unifi", "not polled yet"),
		firstPoll: make(chan struct{})}, nil
}

// SetHoneypotSync wires the receiver of the controller's honeypot list (2.0
// E3). Call before Run.
func (p *Poller) SetHoneypotSync(s HoneypotSync) { p.honeypots = s }

// FirstPoll is closed when the first poll's honeypot step has finished,
// successfully or not (or when Run returns). The prober waits on it, with a bound, so a
// controller-declared honeypot is excluded before the first sweep starts.
func (p *Poller) FirstPoll() <-chan struct{} { return p.firstPoll }

// noHoneypotList is the operator detail when the settings were read but held
// no honeypot list Tessera could use.
const noHoneypotList = "The controller's settings were read, but neither ips.honeypot nor device_guard.decoys was a list of addresses: each was missing, null, or held an entry without a readable address."

// Name identifies the collector (basis of its collector_id).
func (p *Poller) Name() string { return "unifi" }

// Run polls the controller every interval until ctx is canceled. One poll
// failure is logged and retried next cycle — a controller hiccup never stops the
// collector (and never panics across the goroutine boundary; the app's runner
// also recovers).
func (p *Poller) Run(ctx context.Context, sink *observation.Sink) error {
	// Whatever happens, the first-poll signal fires, so nothing waits on a
	// poller that has returned.
	defer p.firstOnce.Do(func() { close(p.firstPoll) })

	// Poll once immediately so the inventory populates without waiting a cycle.
	if err := p.pollOnce(ctx, sink); err != nil && ctx.Err() == nil {
		p.log.Warn("unifi initial poll failed", "err", redact.Error(err))
	}

	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := p.pollOnce(ctx, sink); err != nil && ctx.Err() == nil {
				p.log.Warn("unifi poll failed", "err", redact.Error(err))
			}
		}
	}
}

// pollOnce performs a single fetch+emit cycle. Partial failures are tolerated:
// if clients fetch fails we still try devices/networks, so one bad endpoint
// doesn't blank the whole contribution.
func (p *Poller) pollOnce(ctx context.Context, sink *observation.Sink) error {
	now := time.Now()
	var emits []emit
	var firstErr error
	p.client.newPoll()

	// Honeypots first: the exclusions are in place before anything else this
	// poll writes, and before the first sweep (which waits for this poll).
	if hps, found, err := p.client.fetchHoneypots(ctx); err != nil {
		firstErr = errOnce(firstErr, err)
		p.log.Warn("unifi: could not read the honeypot configuration; keeping the last-known honeypot exclusions", "err", redact.Error(err))
		p.warn(ctx, p.SetWarning(ctx, collector.WarnHoneypotUnread, "The controller's settings could not be read: "+redact.Error(err).Error()))
	} else if !found {
		p.log.Warn("unifi: the controller declared no readable honeypot list (ips.honeypot or device_guard.decoys missing, null or malformed); keeping the last-known honeypot exclusions")
		p.warn(ctx, p.SetWarning(ctx, collector.WarnHoneypotUnread, noHoneypotList))
	} else {
		p.warn(ctx, p.ClearWarning(ctx))
		if p.honeypots != nil {
			if err := p.honeypots.SyncHoneypots(ctx, hps); err != nil {
				firstErr = errOnce(firstErr, err)
			}
		}
		emits = append(emits, mapHoneypots(hps)...)
	}
	// The prober needs only the honeypot step; it does not wait for the
	// client, device and network reads.
	p.firstOnce.Do(func() { close(p.firstPoll) })

	// The cycle's device count (clients plus the controller's own devices)
	// feeds the collapse warning, and only when both reads succeeded.
	devicesSeen, readsOK := 0, true
	if clients, err := p.client.fetchClients(ctx); err != nil {
		firstErr = errOnce(firstErr, err)
		readsOK = false
	} else {
		devicesSeen += len(clients)
		emits = append(emits, mapClients(clients)...)
	}
	if devices, err := p.client.fetchDevices(ctx); err != nil {
		firstErr = errOnce(firstErr, err)
		readsOK = false
	} else {
		devicesSeen += len(devices)
		for _, d := range devices {
			// Surfaces the exact model code the controller reports — handy when a
			// code isn't in the bundled name table (run with -debug).
			p.log.Debug("unifi device", "name", d.Name, "type", d.Type, "model", d.Model, "model_display", d.ModelDisplay, "version", d.Version)
		}
		emits = append(emits, mapDevices(devices)...)
	}
	if networks, err := p.client.fetchNetworks(ctx); err != nil {
		firstErr = errOnce(firstErr, err)
	} else {
		emits = append(emits, mapNetworks(networks)...)
	}

	written := 0
	for _, e := range emits {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := sink.Record(ctx, observation.SourceUniFi, e.subjectType, e.subject,
			e.attr, e.value, e.confidence, observation.At(now)); err != nil {
			// A single malformed record (e.g. a MAC the controller reported in an
			// odd form) shouldn't abort the cycle; log at debug and continue.
			p.log.Debug("unifi observation rejected", "attr", e.attr, "err", err)
			continue
		}
		written++
	}
	p.log.Info("unifi poll complete", "observations", written)
	if readsOK {
		p.Cycle(devicesSeen)
	} else if ctx.Err() == nil {
		p.CycleFailed(firstErr)
	}
	if firstErr != nil {
		p.Failure(firstErr)
	} else {
		p.Success(fmt.Sprintf("polled controller — %d observations", written))
	}
	return redact.Error(firstErr)
}

// warn logs a failure to keep the honeypot warning's start in the store.
// The warning itself is shown either way.
func (p *Poller) warn(ctx context.Context, err error) {
	if err != nil && ctx.Err() == nil {
		p.log.Warn("unifi: could not store when the honeypot list became unreadable", "err", err)
	}
}

func errOnce(existing, err error) error {
	if existing != nil {
		return existing
	}
	return fmt.Errorf("unifi poll: %w", err)
}
