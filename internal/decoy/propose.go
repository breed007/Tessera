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
	Audit(ctx context.Context, username, action, detail string) error
	SettingGet(ctx context.Context, key string) (value string, ok bool, err error)
	SettingSet(ctx context.Context, key, value string, isSecret bool) error
}

// proposedKey is the settings row listing every address ever proposed. An
// operator who deletes a suggestion has declined it; without this record the
// next reconcile would propose it again, forever.
const proposedKey = "decoy_proposed"

// Actor is the name suggestions are created and audited under.
const Actor = "decoy-heuristic"

// AutoApprover is recorded as the approver when auto_exclude_suspected_decoys
// is on, so an operator reading the exclusion can tell nobody looked at it.
const AutoApprover = "auto_exclude_suspected_decoys"

// Propose turns each suspicion into a suggested no-probe exclusion, once per
// address. An address that already has an exclusion of any origin, or that
// was proposed before (and possibly declined), is skipped. With auto set the
// suggestion is created already approved. It returns how many it created.
func Propose(ctx context.Context, st Store, sus []Suspicion, auto bool, now time.Time) (int, error) {
	if len(sus) == 0 {
		return 0, nil
	}
	rows, err := st.ListExclusions(ctx)
	if err != nil {
		return 0, err
	}
	covered := map[string]bool{}
	for _, e := range rows {
		covered[e.Target] = true
	}
	var proposed []string
	if raw, ok, err := st.SettingGet(ctx, proposedKey); err != nil {
		return 0, err
	} else if ok && raw != "" {
		if err := json.Unmarshal([]byte(raw), &proposed); err != nil {
			// A damaged record must not turn into a stream of repeats; stop
			// proposing until it is fixed.
			return 0, fmt.Errorf("decoy: unreadable %s setting: %w", proposedKey, err)
		}
	}

	added := 0
	for _, s := range sus {
		a, err := netip.ParseAddr(s.Target)
		if err != nil {
			continue
		}
		target := a.Unmap().String()
		if covered[target] || slices.Contains(proposed, target) {
			continue
		}
		e := entity.Exclusion{
			Target: target, Kind: entity.TargetIP, Reach: entity.ReachNoProbe,
			Reason: s.Reason, Origin: entity.OriginSuggested,
			CreatedAt: now.UTC().Truncate(time.Second), CreatedBy: Actor,
		}
		if auto {
			at := e.CreatedAt
			e.ApprovedAt, e.ApprovedBy = &at, AutoApprover
		}
		id, err := st.AddExclusion(ctx, e)
		if err != nil {
			return added, err
		}
		added++
		covered[target] = true
		proposed = append(proposed, target)
		action := "exclusion.suggest"
		if auto {
			action = "exclusion.add"
		}
		_ = st.Audit(ctx, Actor, action, fmt.Sprintf("#%d %s %s %s (suspected decoy)", id, e.Reach, e.Kind, target))
	}
	if added > 0 {
		b, _ := json.Marshal(proposed)
		if err := st.SettingSet(ctx, proposedKey, string(b), false); err != nil {
			return added, err
		}
	}
	return added, nil
}
