// Package reconcile folds the append-only observation log into the reconciled
// entity layer (§3.3). It is the ONLY component that reads the log and writes
// entities.
//
// The engine implements the §3.3 rules: MAC-primary identity resolution with
// provisional IP hosts that fold into their owner MAC (incl. randomized-MAC
// handling, §6); confidence-weighting with recency decay and source-priority
// tiers as the tiebreak; manual annotations are authoritative; disagreements on
// high-value attributes are recorded as conflicts rather than silently resolved;
// and addresses age active→stale→free as their newest supporting observation
// ages out. The whole entity layer is reconstructable by replaying the log from
// empty — a single Rebuild does exactly that.
package reconcile

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/netid"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

// Params are the reconciliation thresholds (§3.3), normally sourced from config.
type Params struct {
	StaleAfter         time.Duration    // address active→stale boundary
	FreeAfter          time.Duration    // address stale→free boundary
	ConfidenceHalfLife time.Duration    // confidence halves every half-life of age
	Now                func() time.Time // injectable clock; nil → time.Now
}

// DefaultParams returns the §5 defaults.
func DefaultParams() Params {
	return Params{
		StaleAfter:         24 * time.Hour,
		FreeAfter:          168 * time.Hour,
		ConfidenceHalfLife: 72 * time.Hour,
	}
}

func (p Params) normalized() Params {
	if p.StaleAfter <= 0 {
		p.StaleAfter = 24 * time.Hour
	}
	if p.FreeAfter <= 0 {
		p.FreeAfter = 168 * time.Hour
	}
	if p.ConfidenceHalfLife <= 0 {
		p.ConfidenceHalfLife = 72 * time.Hour
	}
	if p.Now == nil {
		p.Now = time.Now
	}
	return p
}

// Reconciler rebuilds the entity layer from the log.
type Reconciler struct {
	store  store.Store
	log    *slog.Logger
	params Params
	mu     sync.Mutex // serializes Rebuild (background loop + API-triggered rebuilds)
}

// New returns a Reconciler. params may be the zero value; missing thresholds
// fall back to the §5 defaults.
func New(st store.Store, log *slog.Logger, params Params) *Reconciler {
	if log == nil {
		log = slog.Default()
	}
	return &Reconciler{store: st, log: log, params: params.normalized()}
}

// Stats summarizes a rebuild.
type Stats struct {
	Observations int64
	Hosts        int
	Interfaces   int
	Addresses    int
	Conflicts    int
	SharedIDs    int // device identifiers seen on two devices, keying nothing (E4)
}

// Rebuild replays the entire log from empty and atomically replaces the entity
// layer with the result.
func (r *Reconciler) Rebuild(ctx context.Context) (Stats, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	snap, unmarked, firings, err := r.replay(ctx)
	if err != nil {
		return Stats{}, err
	}
	// Record each newly shared identifier in the log before compaction can
	// remove the sightings that proved it (2.0 E4). The mark changes nothing
	// in this snapshot: the identifier is shared already.
	at := r.params.Now().UTC()
	for _, id := range unmarked {
		if _, err := r.store.Append(ctx, observation.Observation{
			ObservedAt: at, Source: observation.SourceReconcile, CollectorID: "reconcile",
			SubjectType: observation.SubjectHost, Subject: id,
			Attribute: observation.AttrDeviceIDShared, Value: "true", Confidence: 100,
		}); err != nil {
			return Stats{}, err
		}
	}
	if err := r.store.ReplaceEntities(ctx, snap); err != nil {
		return Stats{}, err
	}
	// Rule coverage (2.0 E6) is written by Rebuild only. Replay, which is
	// what `tessera diff` runs, never writes it.
	if err := r.store.RecordCoverage(ctx, firings); err != nil {
		return Stats{}, err
	}

	count, err := r.store.CountObservations(ctx)
	if err != nil {
		return Stats{}, err
	}
	stats := Stats{
		Observations: count,
		Hosts:        len(snap.Hosts),
		Interfaces:   len(snap.Interfaces),
		Addresses:    len(snap.Addresses),
		Conflicts:    len(snap.Conflicts),
		SharedIDs:    len(snap.SharedDeviceIDs),
	}
	r.log.Info("reconcile rebuild complete",
		"observations", stats.Observations,
		"hosts", stats.Hosts,
		"interfaces", stats.Interfaces,
		"addresses", stats.Addresses,
		"conflicts", stats.Conflicts,
		"shared_device_ids", stats.SharedIDs)
	return stats, nil
}

// Replay folds the log into a snapshot exactly as Rebuild does, and returns it
// without writing anything. It is what `tessera diff` compares: the entities
// this build would derive from a log, next to the ones stored beside it. Given
// the same log, merges, precedence and clock it returns the same snapshot every
// time.
func (r *Reconciler) Replay(ctx context.Context) (entity.Snapshot, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	snap, _, _, err := r.replay(ctx)
	return snap, err
}

// replay runs one reconciliation in two passes: pass 1 resolves current IP→MAC
// ownership; pass 2 folds every observation onto its canonical host. now is
// captured once so the reconciliation is internally consistent. It also
// returns the shared identifiers the log carries no mark for yet, and which
// rules and identity probes fired (2.0 E6).
func (r *Reconciler) replay(ctx context.Context) (entity.Snapshot, []string, []entity.Firing, error) {
	eng := newEngine(r.params.Now().UTC(), r.params)

	// Operator merge links fold one host identity into another (§ host merge).
	merges, err := r.store.ListMerges(ctx)
	if err != nil {
		return entity.Snapshot{}, nil, nil, err
	}
	rawMerges := make(map[string]string, len(merges))
	for _, m := range merges {
		rawMerges[m.Secondary] = m.Primary
	}
	// Source-precedence policy (attribute → preferred source).
	prec, err := r.store.ListPrecedence(ctx)
	if err != nil {
		return entity.Snapshot{}, nil, nil, err
	}
	for _, p := range prec {
		eng.precedence[p.Attribute] = p.Source
	}

	// Controller-declared honeypots in effect now (2.0 E3): the live record
	// the ownership guard follows, the same one the prober obeys.
	excl, err := r.store.ListExclusions(ctx)
	if err != nil {
		return entity.Snapshot{}, nil, nil, err
	}
	for _, x := range excl {
		if x.Origin != entity.OriginController || x.Kind != entity.TargetIP || !x.InEffect(eng.now) {
			continue
		}
		if ip, _, err := netid.NormalizeIP(x.Target); err == nil {
			eng.declared[ip] = true
		}
	}

	// Pass 1: ip_binding ownership, identifier sightings and shared marks.
	if err := r.store.Each(ctx, 0, func(obs observation.Observation) error {
		eng.observeBinding(obs)
		eng.observeIdentity(obs)
		return nil
	}); err != nil {
		return entity.Snapshot{}, nil, nil, err
	}
	// Between the passes: which identifiers key which addresses (E4), then
	// the operator's merge links expressed in the keys hosts will carry.
	eng.resolveIdentities()
	eng.translateMerges(rawMerges)
	// Pass 2: fold all observations.
	if err := r.store.Each(ctx, 0, func(obs observation.Observation) error {
		eng.apply(obs)
		return nil
	}); err != nil {
		return entity.Snapshot{}, nil, nil, err
	}

	snap, conflicts := eng.snapshot()
	snap.Conflicts = toConflicts(conflicts)
	snap.SharedDeviceIDs = eng.sharedIDs()
	keyed := map[string]int{}
	for _, h := range snap.Hosts {
		if kind, _, ok := strings.Cut(h.StableID, ":"); ok && observation.IsDeviceIDKey(h.StableID) {
			keyed[kind]++
		}
	}
	return snap, eng.unmarkedShared(), eng.cov.firings(keyed), nil
}

// toConflicts converts the engine's internal conflict records into entity rows
// with deterministic ids (sorted by subject then attribute).
func toConflicts(recs []conflictRec) []entity.Conflict {
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].subject != recs[j].subject {
			return recs[i].subject < recs[j].subject
		}
		return recs[i].attribute < recs[j].attribute
	})
	out := make([]entity.Conflict, 0, len(recs))
	for i, c := range recs {
		out = append(out, entity.Conflict{
			ID:        int64(i + 1),
			Subject:   c.subject,
			Attribute: c.attribute,
			ValueA:    c.valueA,
			SourceA:   c.sourceA,
			CountA:    c.countA,
			LastSeenA: c.lastA,
			ValueB:    c.valueB,
			SourceB:   c.sourceB,
			CountB:    c.countB,
			LastSeenB: c.lastB,
			ConfA:     c.confA,
			ConfB:     c.confB,
			OpenedAt:  c.openedAt,
			Resolved:  false,
		})
	}
	return out
}
