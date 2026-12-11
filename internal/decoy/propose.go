package decoy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// Store is what proposing a suggestion needs: the exclusions, the audit
// trail, and a settings row to remember what was already proposed.
type Store interface {
	ListExclusions(ctx context.Context) ([]entity.Exclusion, error)
	AddExclusion(ctx context.Context, e entity.Exclusion) (int64, error)
	DeleteExclusion(ctx context.Context, id int64) error
	// ClearExclusionExpiry removes an exclusion's expiry in place.
	ClearExclusionExpiry(ctx context.Context, id int64) error
	Audit(ctx context.Context, username, action, detail string) error
	SettingGet(ctx context.Context, key string) (value string, ok bool, err error)
	SettingSet(ctx context.Context, key, value string, isSecret bool) error
}

// proposedKey is the settings row listing the addresses currently proposed
// or declined. An operator who deletes a suggestion has declined it; without
// this record the next reconcile would propose it again, forever.
const proposedKey = "decoy_proposed"

// Actor is the name suggestions are created and audited under.
const Actor = entity.DecoyActor

// AutoApprover is recorded as the approver when auto_exclude_suspected_decoys
// is on, so an operator reading the exclusion can tell nobody looked at it.
const AutoApprover = "auto_exclude_suspected_decoys"

// An auto-applied suggestion has no expiry. It is lifted only on evidence
// that needs no probe (2.0 B1): a DHCP lease for the address, or a
// controller listing a client there, seen after the exclusion was made (see
// Lift). A decoy never asks for a lease and a controller never lists its own
// honeypot as a client, so either means a real device answers there now.
// Re-probing the address on a timer to find out, as 2.0 E3 did, sent a real
// decoy a sweep of probes every two weeks, which is what the exclusion is
// for. A suggestion an operator approved is the operator's decision and is
// never lifted automatically.

// Lift is the non-probe evidence Propose reads: per address (canonical
// form), the latest time a DHCP lease or a controller's client list showed a
// device there.
type Lift map[string]time.Time

// liftSources are the sources whose word that a device holds an address
// needs no probe: a controller's client list, a DHCP server's lease table,
// and DHCP traffic seen passively.
var liftSources = map[observation.Source]bool{
	observation.SourceUniFi:       true,
	observation.SourceDHCPLeases:  true,
	observation.SourcePassiveDHCP: true,
}

// LiftEvidence builds a Lift from observations: a DHCP lease on an address,
// or an address bound to a MAC, from a source that sends no probe. Anything
// else is ignored, so the caller may pass a broad query's rows.
func LiftEvidence(obs []observation.Observation) Lift {
	out := Lift{}
	for _, o := range obs {
		if !liftSources[o.Source] {
			continue
		}
		var addr string
		switch o.Attribute {
		case observation.AttrDHCPLease:
			addr = o.Subject
		case observation.AttrIPBinding:
			addr = o.Value
		default:
			continue
		}
		a, err := netip.ParseAddr(addr)
		if err != nil {
			continue
		}
		k := a.Unmap().String()
		if o.ObservedAt.After(out[k]) {
			out[k] = o.ObservedAt
		}
	}
	return out
}

// Result counts what Propose did.
type Result struct {
	Added, Withdrawn, Lifted int
	Rewritten                int // older automatic exclusions rewritten without an expiry
}

// Changed reports whether any exclusion was written or removed.
func (r Result) Changed() bool { return r.Added+r.Withdrawn+r.Lifted+r.Rewritten > 0 }

// Propose reconciles the heuristic's suggestions with the current suspects:
//
//   - each new suspect gets a suggested no-probe exclusion, approved at once
//     when auto is set; an address that already has an exclusion of any
//     origin, or that was proposed and declined, is skipped;
//   - a pending suggestion whose host no longer qualifies (a banner appeared,
//     or the evidence aged out) is withdrawn, and may be proposed again later;
//   - an auto-applied suggestion is lifted when lift shows a device at its
//     address after it was made, and never otherwise. One written by an
//     older build with an expiry is rewritten without it, so it is not
//     lifted by the clock either.
func Propose(ctx context.Context, st Store, sus []Suspicion, auto bool, lift Lift, now time.Time) (Result, error) {
	var res Result
	rows, err := st.ListExclusions(ctx)
	if err != nil {
		return res, err
	}
	var proposed []string
	if raw, ok, err := st.SettingGet(ctx, proposedKey); err != nil {
		return res, err
	} else if ok && raw != "" {
		if err := json.Unmarshal([]byte(raw), &proposed); err != nil {
			// A damaged record must not turn into a stream of repeats; stop
			// proposing until it is fixed.
			return res, fmt.Errorf("decoy: unreadable %s setting: %w", proposedKey, err)
		}
	}
	suspected := map[string]Suspicion{}
	for _, s := range sus {
		if a, err := netip.ParseAddr(s.Target); err == nil {
			suspected[a.Unmap().String()] = s
		}
	}
	forget := func(target string) {
		proposed = slices.DeleteFunc(proposed, func(p string) bool { return p == target })
	}

	covered := map[string]bool{}
	for _, e := range rows {
		mine := e.Origin == entity.OriginSuggested && e.CreatedBy == Actor
		switch {
		case mine && e.Pending() && suspected[e.Target].Target == "":
			if err := st.DeleteExclusion(ctx, e.ID); err != nil {
				return res, err
			}
			res.Withdrawn++
			forget(e.Target)
			_ = st.Audit(ctx, Actor, "exclusion.withdraw", fmt.Sprintf("#%d %s (no longer looks like a decoy)", e.ID, e.Target))
			continue
		case mine && e.ApprovedBy == AutoApprover && lift[e.Target].After(e.CreatedAt):
			if err := st.DeleteExclusion(ctx, e.ID); err != nil {
				return res, err
			}
			res.Lifted++
			forget(e.Target)
			_ = st.Audit(ctx, Actor, "exclusion.delete", fmt.Sprintf("#%d %s (a DHCP lease or the controller's client list shows a device there; probing resumes)", e.ID, e.Target))
			continue
		case mine && e.ApprovedBy == AutoApprover && e.ExpiresAt != nil:
			// Written by a build that let automatic exclusions expire.
			// Clear the expiry in place: one update, so there is no moment
			// when the address has no exclusion and could be probed.
			if err := st.ClearExclusionExpiry(ctx, e.ID); err != nil {
				return res, err
			}
			res.Rewritten++
			_ = st.Audit(ctx, Actor, "exclusion.update", fmt.Sprintf("#%d %s (expiry removed; lifted only by a DHCP lease or the controller's client list)", e.ID, e.Target))
		}
		covered[e.Target] = true
	}

	targets := make([]string, 0, len(suspected))
	for t := range suspected {
		targets = append(targets, t)
	}
	slices.Sort(targets)
	for _, target := range targets {
		if covered[target] || slices.Contains(proposed, target) {
			continue
		}
		created := now.UTC().Truncate(time.Second)
		e := entity.Exclusion{
			Target: target, Kind: entity.TargetIP, Reach: entity.ReachNoProbe,
			Reason: suspected[target].Reason, Origin: entity.OriginSuggested,
			CreatedAt: created, CreatedBy: Actor,
		}
		if auto {
			e.ApprovedAt, e.ApprovedBy = &created, AutoApprover
		}
		id, err := st.AddExclusion(ctx, e)
		if err != nil {
			return res, err
		}
		res.Added++
		proposed = append(proposed, target)
		action := "exclusion.suggest"
		if auto {
			action = "exclusion.add"
		}
		_ = st.Audit(ctx, Actor, action, fmt.Sprintf("#%d %s %s %s (suspected decoy)", id, e.Reach, e.Kind, target))
	}
	if res.Changed() {
		b, _ := json.Marshal(proposed)
		if err := st.SettingSet(ctx, proposedKey, string(b), false); err != nil {
			return res, err
		}
	}
	return res, nil
}
