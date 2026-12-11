package reconcile

import (
	"math"
	"time"

	"github.com/breed007/Tessera/internal/naming"
	"github.com/breed007/Tessera/internal/observation"
)

// scored is an observation paired with its effective (decayed) confidence and
// source tier — the inputs to the §3.3 tiebreak.
type scored struct {
	obs  observation.Observation
	eff  float64 // confidence decayed by age
	tier Tier
}

// conflictFloor is the minimum effective confidence a disagreeing observation
// must carry before it is worth recording as a conflict — keeps heavily-decayed
// or low-confidence noise from opening spurious conflicts. (Configurable later.)
const conflictFloor = 10.0

// holdFloor is the lower floor a repeatedly reported model value keeps its
// claim down to under the specificity guard (see mostSpecific).
const holdFloor = conflictFloor / 4

// effective applies recency decay to a raw confidence (§3.3): confidence halves
// every confidenceHalfLife of age. now is captured once per rebuild so a single
// reconciliation is internally consistent.
func effective(rawConfidence int, observedAt, now time.Time, halfLife time.Duration) float64 {
	age := now.Sub(observedAt)
	if age <= 0 {
		return float64(rawConfidence)
	}
	if halfLife <= 0 {
		return float64(rawConfidence)
	}
	return float64(rawConfidence) * math.Pow(0.5, age.Seconds()/halfLife.Seconds())
}

// better reports whether a should beat b for "current value" of an attribute:
// higher effective confidence, then lower (better) source tier, then more recent
// observation, then higher id — the last two purely for deterministic replay.
func better(a, b scored) bool {
	if a.eff != b.eff {
		return a.eff > b.eff
	}
	if a.tier != b.tier {
		return a.tier < b.tier
	}
	if !a.obs.ObservedAt.Equal(b.obs.ObservedAt) {
		return a.obs.ObservedAt.After(b.obs.ObservedAt)
	}
	return a.obs.ID > b.obs.ID
}

// resolver accumulates the candidate observations for one (subject, attribute)
// and resolves the current value under the §3.3 rules.
type resolver struct {
	cands []scored
}

func (r *resolver) add(s scored) { r.cands = append(r.cands, s) }

// winner returns the current value's observation. Manual annotations are
// authoritative and always win (§3.2) — the latest manual beats any discovered
// value. Otherwise the highest effective-confidence candidate wins.
func (r *resolver) winner() (scored, bool) {
	var best, manual scored
	var haveBest, haveManual bool
	for _, c := range r.cands {
		if c.obs.Source == observation.SourceManual {
			if !haveManual || laterManual(c, manual) {
				manual, haveManual = c, true
			}
			continue
		}
		if !haveBest || better(c, best) {
			best, haveBest = c, true
		}
	}
	if haveManual {
		return manual, true
	}
	return best, haveBest
}

// winnerByConfidence resolves purely on effective confidence + source tier + age,
// with NO manual-wins short-circuit. Used for IP ownership: a hand-documented
// binding (e.g. a manually-added device) must not steal a live, higher-confidence
// binding off the real host — discovery wins, and the manual binding only takes
// the address when it's genuinely uncontested.
func (r *resolver) winnerByConfidence() (scored, bool) {
	var best scored
	var have bool
	for _, c := range r.cands {
		if !have || better(c, best) {
			best, have = c, true
		}
	}
	return best, have
}

// bestExcept returns the best-ranked candidate that skip does not reject and
// whose effective confidence is at least floor, or
// ok=false if there is none.
func (r *resolver) bestExcept(skip func(observation.Observation) bool, floor float64) (scored, bool) {
	var best scored
	var have bool
	if r == nil {
		return best, false
	}
	for _, c := range r.cands {
		if skip(c.obs) || c.eff < floor {
			continue
		}
		if !have || better(c, best) {
			best, have = c, true
		}
	}
	return best, have
}

// laterManual breaks ties between manual annotations by recency then id.
func laterManual(a, b scored) bool {
	if !a.obs.ObservedAt.Equal(b.obs.ObservedAt) {
		return a.obs.ObservedAt.After(b.obs.ObservedAt)
	}
	return a.obs.ID > b.obs.ID
}

// conflict finds the strongest candidate that disagrees with the winner on both
// value and source — the §3.3 "two sources disagree" case. It is only meaningful
// for high-value attributes (the caller decides which). The winner stays current;
// bestFromSource returns the strongest candidate from a given source, or
// ok=false if that source contributed nothing. Used by the source-precedence
// policy ("always prefer source X for attribute Y").
func (r *resolver) bestFromSource(src string) (scored, bool) {
	var best scored
	var have bool
	for _, c := range r.cands {
		if string(c.obs.Source) == src {
			if !have || better(c, best) {
				best, have = c, true
			}
		}
	}
	return best, have
}

// mostSpecific applies the model specificity guard (2.0 E5) to a ranked
// winner: if another candidate says the same thing with more words, it
// replaces the winner, whatever the two sources' ranks. A vaguer report is
// not evidence against a precise one: a controller that names a device
// "Widget 4K" has not contradicted the device's own "Widget 4K (3rd
// generation)". The step repeats, taking the best-ranked of the more specific
// candidates each time, until none is left; each step adds words, so it ends.
//
// Only a candidate that is still live evidence can take over: its effective
// (decayed) confidence must be at least conflictFloor, the same bar a value
// must clear to be worth a conflict. Without it, one weak report from months
// ago that happens to be longer would hold the model forever against any
// number of fresh reports, because the log keeps every value's first row.
// When the guard does override the ranked winner, the reconciler opens a
// model conflict between the two, so the choice is visible and correctable.
//
// The floor has hysteresis (2.0 B1). A value reported more than once has
// held the model, and it keeps its claim down to holdFloor, a quarter of the
// entry floor. Without that, a value from a source that reports about once a
// week decayed below the floor a few hours before each report, and the model
// flipped to the vaguer value and back every week. A one-off report still has
// to clear the full floor, and the hold still runs out: at the default
// half-life, two extra half-lives (six days) past the entry floor.
//
// It is decided from the log alone (how many rows carry the value), so a
// replay gives the same answer, and compaction keeps it: it keeps the first
// and latest row of every value.
//
// A manual value is returned as it is. An operator who shortens a model has
// corrected it, and the guard is about collectors, not about overruling the
// person running Tessera.
func (r *resolver) mostSpecific(w scored) scored {
	if w.obs.Source == observation.SourceManual {
		return w
	}
	reports := map[string]int{}
	for _, c := range r.cands {
		reports[c.obs.Value]++
	}
	for {
		var next scored
		var have bool
		for _, c := range r.cands {
			if c.eff < conflictFloor && (reports[c.obs.Value] < 2 || c.eff < holdFloor) {
				continue
			}
			if naming.LessSpecific(w.obs.Value, c.obs.Value) && (!have || better(c, next)) {
				next, have = c, true
			}
		}
		if !have {
			return w
		}
		w = next
	}
}

// specificityRelated reports whether one model value is a less specific form
// of the other: the two agree, and their difference is not a conflict.
func specificityRelated(a, b string) bool {
	return naming.LessSpecific(a, b) || naming.LessSpecific(b, a)
}

// support returns how many candidate observations carry a given value and the
// most recent time it was observed — the provenance shown for a conflict side.
func (r *resolver) support(value string) (count int, last time.Time) {
	for _, c := range r.cands {
		if c.obs.Value == value {
			count++
			if c.obs.ObservedAt.After(last) {
				last = c.obs.ObservedAt
			}
		}
	}
	return count, last
}

// the disagreement is surfaced.
//
// agree, when set, names value pairs that differ as strings but say the same
// thing, so they are not a disagreement either.
func (r *resolver) conflict(winner scored, agree func(a, b string) bool) (scored, bool) {
	var alt scored
	var have bool
	for _, c := range r.cands {
		if c.obs.Value == winner.obs.Value || c.obs.Source == winner.obs.Source {
			continue
		}
		if agree != nil && agree(winner.obs.Value, c.obs.Value) {
			continue
		}
		if c.eff < conflictFloor {
			continue
		}
		if !have || better(c, alt) {
			alt, have = c, true
		}
	}
	return alt, have
}
