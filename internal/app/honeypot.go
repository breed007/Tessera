package app

import (
	"context"
	"time"

	"github.com/breed007/Tessera/internal/collector/active"
	"github.com/breed007/Tessera/internal/collector/unifi"
	"github.com/breed007/Tessera/internal/decoy"
	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// auditor records an action in the audit trail (*account.Manager).
type auditor interface {
	Audit(ctx context.Context, username, action, detail string) error
}

// controllerStore is the exclusion store plus the audit trail, which is what
// a controller sync writes through.
type controllerStore struct {
	store.ExclusionStore
	auditor
}

// honeypotSync turns the controller's honeypot list into controller-origin
// no-probe exclusions (2.0 E3).
type honeypotSync struct {
	excl *exclusion.Registry
	st   exclusion.ControllerStore
}

const (
	honeypotReason         = "Honeypot declared by the UniFi controller; any connection to it is logged as a security detection"
	honeypotReasonDisabled = "Honeypot address configured on the UniFi controller (the honeypot is currently disabled there)"
)

func (h honeypotSync) SyncHoneypots(ctx context.Context, hps []unifi.Honeypot) error {
	want := make([]exclusion.ControllerTarget, 0, len(hps))
	for _, hp := range hps {
		reason := honeypotReason
		if !hp.Enabled {
			reason = honeypotReasonDisabled
		}
		want = append(want, exclusion.ControllerTarget{Addr: hp.Addr, Reason: reason})
	}
	return h.excl.SyncController(ctx, h.st, "unifi", want)
}

// silentEvidenceLimit bounds the silence evidence read per reconcile.
const silentEvidenceLimit = 5000

// proposeDecoys runs the decoy heuristic over the current entities and files
// a suggested no-probe exclusion for each new suspect, approved at once only
// when auto_exclude_suspected_decoys is set. Failures are logged and never
// disturb the reconcile loop.
func (a *App) proposeDecoys(ctx context.Context) {
	if a.decoys == nil {
		return
	}
	snap, err := a.store.LoadEntities(ctx)
	if err != nil {
		a.log.Warn("decoy heuristic: could not read entities", "err", err)
		return
	}
	a.exclusions.Apply(&snap)
	// Proven silence is rare (only 22 and HTTP ports that sent zero bytes), so
	// the newest few thousand rows cover every host's latest sweep.
	silent, _, err := a.store.QueryObservations(ctx, store.ObservationFilter{
		Attribute: string(observation.AttrSilentService), Limit: silentEvidenceLimit,
	})
	if err != nil {
		a.log.Warn("decoy heuristic: could not read silence evidence", "err", err)
		return
	}
	now := time.Now()
	auto := a.cfg.ActiveProbe.AutoExcludeSuspectedDecoys
	res, err := decoy.Propose(ctx, a.decoys, decoy.Suspects(snap, silent, now), auto, now)
	if err != nil {
		a.log.Warn("decoy heuristic: could not update suggestions", "err", err)
	}
	if !res.Changed() {
		return
	}
	switch {
	case res.Added > 0 && auto:
		a.log.Warn("decoy heuristic: excluded suspected decoys from probing (auto_exclude_suspected_decoys is on)", "count", res.Added)
	case res.Added > 0:
		a.log.Info("decoy heuristic: suggested excluding suspected decoys; approve them under Exclusions", "count", res.Added)
	}
	if res.Withdrawn+res.Expired > 0 {
		a.log.Info("decoy heuristic: withdrew suggestions that no longer hold", "withdrawn", res.Withdrawn, "expired", res.Expired)
	}
	if err := a.exclusions.Load(ctx); err != nil {
		a.log.Warn("decoy heuristic: could not reload exclusions", "err", err)
	}
}

// probeReady reports, without waiting, whether probes may go out: the
// controller's first honeypot sync has finished, or the same bound the
// prober uses has passed. Settings test buttons use it; they cannot wait 90
// seconds inside a request.
func (a *App) probeReady() bool {
	if a.probeGate == nil {
		return true
	}
	select {
	case <-a.probeGate:
		return true
	default:
	}
	return time.Since(a.started) >= active.DefaultStartGateTimeout
}

// waitProbeGate holds an on-demand rescan until the controller's first
// honeypot sync, with the same bound as the scheduled sweep. A rescan asked
// for in the first seconds after a start must not reach a honeypot the
// controller is about to declare.
func (a *App) waitProbeGate(ctx context.Context) error {
	if a.probeGate == nil {
		return nil
	}
	t := time.NewTimer(active.DefaultStartGateTimeout)
	defer t.Stop()
	select {
	case <-a.probeGate:
	case <-t.C:
		a.log.Warn("rescan: controller did not answer in time; probing with the stored exclusions")
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}
