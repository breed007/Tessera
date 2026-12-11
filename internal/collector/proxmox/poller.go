package proxmox

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/observation"
)

// Poller is the long-running Proxmox collector. Each cycle it enumerates nodes,
// their VMs and CTs, reads each guest's config, and emits MAC-keyed observations.
type Poller struct {
	client   *Client
	name     string
	interval time.Duration
	log      *slog.Logger
	parts    collector.Parts // what each guest last returned, for partial reads (2.0 E6)
	*collector.Health
}

// NewPoller builds a Proxmox poller. name distinguishes multiple instances in the
// collector list and health/status display (e.g. "proxmox" or "proxmox:pve-lab").
func NewPoller(name string, cfg Config, interval time.Duration, log *slog.Logger) *Poller {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	if name == "" {
		name = "proxmox"
	}
	if log == nil {
		log = slog.Default()
	}
	return &Poller{client: New(cfg), name: name, interval: interval, log: log, Health: collector.NewHealth(name, "not polled yet")}
}

func (p *Poller) Name() string { return p.name }

// Run polls until ctx is canceled; a failed cycle is logged and retried.
func (p *Poller) Run(ctx context.Context, sink *observation.Sink) error {
	if err := p.pollOnce(ctx, sink); err != nil && ctx.Err() == nil {
		p.log.Warn("proxmox initial poll failed", "err", err)
	}
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := p.pollOnce(ctx, sink); err != nil && ctx.Err() == nil {
				p.log.Warn("proxmox poll failed", "err", err)
			}
		}
	}
}

func (p *Poller) pollOnce(ctx context.Context, sink *observation.Sink) error {
	now := time.Now()
	nodes, err := p.client.fetchNodes(ctx)
	if err != nil {
		p.Failure(err)
		if ctx.Err() == nil {
			p.CycleFailed(err)
		}
		return err
	}
	var emits []emit
	var firstErr error
	// Each guest is a part of the read; a node whose guest list fails, or a
	// guest whose config fails, holds only the devices it returned last time.
	read := map[string]collector.Part{}
	var failed []string
	for _, n := range nodes {
		for _, kind := range []string{"qemu", "lxc"} {
			guests, err := p.client.fetchGuests(ctx, n.Node, kind)
			if err != nil {
				firstErr = errOnce(firstErr, err)
				failed = append(failed, n.Node+"/"+kind)
				continue
			}
			for _, g := range guests {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				key := fmt.Sprintf("%s/%s/%d", n.Node, kind, g.VMID)
				cfg, err := p.client.fetchConfig(ctx, n.Node, kind, g.VMID)
				if err != nil {
					firstErr = errOnce(firstErr, err)
					failed = append(failed, key)
					continue
				}
				out := mapGuest(kind, g.Name, cfg)
				part := collector.Part{Devices: 1}
				for _, e := range out {
					part.Subjects = append(part.Subjects, e.subject)
				}
				read[key] = part
				emits = append(emits, out...)
			}
		}
	}

	written := 0
	for _, e := range emits {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := sink.Record(ctx, observation.SourceProxmox, e.subjectType, e.subject, e.attr, e.value, e.confidence, observation.At(now)); err != nil {
			p.log.Debug("proxmox observation rejected", "attr", e.attr, "err", err)
			continue
		}
		written++
	}
	p.log.Info("proxmox poll complete", "nodes", len(nodes), "observations", written)
	if firstErr != nil {
		p.Failure(firstErr)
	} else {
		p.Success(fmt.Sprintf("polled — %d guest observations", written))
	}
	p.parts.Report(p.Health, read, failed, firstErr)
	return firstErr
}

// Test verifies the connection by listing nodes; returns the node count.
func Test(ctx context.Context, cfg Config) (int, error) {
	nodes, err := New(cfg).fetchNodes(ctx)
	return len(nodes), err
}

func errOnce(existing, err error) error {
	if existing != nil {
		return existing
	}
	return err
}
