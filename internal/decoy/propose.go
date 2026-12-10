package decoy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// Store is what proposing a suggestion needs: the exclusions, the audit
// trail, and a settings row to remember what was already proposed.
type Store interface {
	ListExclusions(ctx context.Context) ([]entity.Exclusion, error)
	AddExclusion(ctx context.Context, e entity.Exclusion) (int64, error)
	DeleteExclusion(ctx context.Context, id int64) error
	Audit(ctx context.Context, username, action, detail string) error
	SettingGet(ctx context.Context, key string) (value string, ok bool, err error)
	SettingSet(ctx context.Context, key, value string, isSecret bool) error
}

// proposedKey is the settings row listing the addresses currently proposed
// or declined. An operator who deletes a suggestion has declined it; without
// this record the next reconcile would propose it again, forever.
const proposedKey = "decoy_proposed"

// Actor is the name suggestions are created and audited under.
const Actor = "decoy-heuristic"

// AutoApprover is recorded as the approver when auto_exclude_suspected_decoys
// is on, so an operator reading the exclusion can tell nobody looked at it.
const AutoApprover = "auto_exclude_suspected_decoys"

// AutoExpiry is how long an auto-applied suggestion lasts. A no-probe
// exclusion stops the probing that could show the host is not a decoy after
// all (a banner appearing), so an unattended one must not last forever. When
// it expires it is removed, probing resumes, and the host is suggested again
// only if a new sweep proves it silent again (EvidenceMaxAge is shorter than
// this, so the old evidence has aged out by then). A suggestion an operator
// approved is the operator's decision and does not expire.
const AutoExpiry = 14 * 24 * time.Hour

// Result counts what Propose did.
type Result struct {
	Added, Withdrawn, Expired int
}

// Changed reports whether any exclusion was written or removed.
func (r Result) Changed() bool { return r.Added+r.Withdrawn+r.Expired > 0 }

// Propose reconciles the heuristic's suggestions with the current suspects:
//
//   - each new suspect gets a suggested no-probe exclusion, approved at once
//     (with AutoExpiry) when auto is set; an address that already has an
//     exclusion of any origin, or that was proposed and declined, is skipped;
//   - a pending suggestion whose host no longer qualifies (a banner appeared,
//     or the evidence aged out) is withdrawn, and may be proposed again later;
//   - an expired auto-applied suggestion is removed so the host is re-verified.
func Propose(ctx context.Context, st Store, sus []Suspicion, auto bool, now time.Time) (Result, error) {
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
		case mine && e.ApprovedBy == AutoApprover && e.Expired(now):
			if err := st.DeleteExclusion(ctx, e.ID); err != nil {
				return res, err
			}
			res.Expired++
			forget(e.Target)
			_ = st.Audit(ctx, Actor, "exclusion.delete", fmt.Sprintf("#%d %s (automatic exclusion expired; probing resumes to re-check)", e.ID, e.Target))
			continue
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
			expires := created.Add(AutoExpiry)
			e.ApprovedAt, e.ApprovedBy, e.ExpiresAt = &created, AutoApprover, &expires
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
