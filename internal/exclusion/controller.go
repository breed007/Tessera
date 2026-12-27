package exclusion

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// ControllerStore is the persistence a controller sync writes through.
type ControllerStore interface {
	ListExclusions(ctx context.Context) ([]entity.Exclusion, error)
	AddExclusion(ctx context.Context, e entity.Exclusion) (int64, error)
	DeleteExclusion(ctx context.Context, id int64) error
	Audit(ctx context.Context, username, action, detail string) error
}

// ControllerTarget is one address a controller declares must not be probed.
type ControllerTarget struct {
	Addr   netip.Addr
	Reason string
}

// SyncController makes the controller-origin exclusions that source created
// match want exactly (2.0 E3): a declared address gains a no-probe exclusion,
// and one the controller no longer declares loses it. source names the
// controller ("unifi") and is stored as the creator, so two controllers never
// remove each other's exclusions.
//
// The caller only calls it after the controller answered with its current
// list. When the controller cannot be read, nothing is called and the stored
// exclusions, which survive a restart, keep applying: an outage never lifts a
// honeypot exclusion. Additions are written before removals, and the registry
// is reloaded before returning, so the prober sees the new set at its next
// send.
func (r *Registry) SyncController(ctx context.Context, st ControllerStore, source string, want []ControllerTarget) error {
	creator := "controller:" + source
	rows, err := st.ListExclusions(ctx)
	if err != nil {
		return fmt.Errorf("exclusions: controller sync: %w", err)
	}
	have := map[string]entity.Exclusion{}
	for _, e := range rows {
		if e.Origin == entity.OriginController && e.CreatedBy == creator && e.Kind == entity.TargetIP {
			have[e.Target] = e
		}
	}
	wanted := map[string]bool{}
	changed := false
	var firstErr error
	for _, t := range want {
		if !t.Addr.IsValid() {
			continue
		}
		target := t.Addr.Unmap().WithZone("").String()
		wanted[target] = true
		if _, ok := have[target]; ok {
			continue
		}
		id, err := st.AddExclusion(ctx, entity.Exclusion{
			Target: target, Kind: entity.TargetIP, Reach: entity.ReachNoProbe,
			Reason: t.Reason, Origin: entity.OriginController,
			CreatedAt: r.now().UTC().Truncate(time.Second), CreatedBy: creator,
		})
		if err != nil {
			firstErr = keepFirst(firstErr, err)
			continue
		}
		changed = true
		_ = st.Audit(ctx, creator, "exclusion.add", fmt.Sprintf("#%d %s %s %s (controller)", id, entity.ReachNoProbe, entity.TargetIP, target))
		r.log.Info("exclusions: controller declared an address; excluded from probing", "id", id, "source", source)
	}
	for target, e := range have {
		if wanted[target] {
			continue
		}
		if err := st.DeleteExclusion(ctx, e.ID); err != nil {
			firstErr = keepFirst(firstErr, err)
			continue
		}
		changed = true
		_ = st.Audit(ctx, creator, "exclusion.delete", fmt.Sprintf("#%d %s %s %s (controller)", e.ID, e.Reach, e.Kind, e.Target))
		r.log.Info("exclusions: controller no longer declares an address; exclusion removed", "id", e.ID, "source", source)
	}
	if changed {
		if err := r.Load(ctx); err != nil {
			firstErr = keepFirst(firstErr, err)
		}
	}
	if firstErr != nil {
		return fmt.Errorf("exclusions: controller sync: %w", firstErr)
	}
	return nil
}

func keepFirst(have, err error) error {
	if have != nil {
		return have
	}
	return err
}
