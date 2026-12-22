package api

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/breed007/Tessera/internal/collector/passive"
	"github.com/breed007/Tessera/internal/coverage"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/health"
)

// coverageResponse is the E6 report plus what the sources screen needs
// beyond one collector's current health (2.0 U6): each collector's recent
// history and whether it is flapping.
type coverageResponse struct {
	coverage.Report
	History []sourceHistory `json:"history"`
}

// sourceHistory sums up one collector's stored cycles over the last
// health window. Counts include every device the collector returned.
type sourceHistory struct {
	Name string `json:"name"`
	// The newest cycle that read its devices, and how many it returned.
	LastGoodAt    *time.Time `json:"last_good_at,omitempty"`
	LastGoodCount int        `json:"last_good_count"`
	// Over the window: the cycles that read their devices and the range of
	// their counts, the cycles that failed, and the oldest cycle kept.
	From   time.Time `json:"from"`
	Reads  int       `json:"reads"`
	Failed int       `json:"failed"`
	Min    int       `json:"min"`
	Max    int       `json:"max"`
	// Flapping is set from the newest flapping or steady event (2.0 B2):
	// the collector keeps failing and recovering, and its changes are not
	// recorded one by one until it is steady.
	Flapping      bool       `json:"flapping"`
	FlappingSince *time.Time `json:"flapping_since,omitempty"`
}

// handleCoverage serves GET /api/v1/coverage (2.0 E6): every inference rule
// and identity probe with what it matches here and when it last fired, each collector's
// health and recent history, and what this install cannot see. Read-only, so
// any authenticated user may see it; a viewer is not shown an exclusion that
// names a hidden device among what the install cannot see.
func (s *Server) handleCoverage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now()
	var rep coverage.Report
	if s.coverage != nil {
		var err error
		if rep, err = s.coverage(ctx); err != nil {
			s.log.Error("coverage failed", "err", err)
			writeErr(w, http.StatusInternalServerError, "coverage unavailable")
			return
		}
	} else {
		firings, err := s.store.ListCoverage(ctx)
		if err != nil {
			s.log.Error("coverage failed", "err", err)
			writeErr(w, http.StatusInternalServerError, "coverage unavailable")
			return
		}
		rep = coverage.Build(now, firings, nil, coverage.Visibility{CaptureBuilt: passive.CaptureBuilt})
	}
	rows, err := s.visibleExclusions(r)
	if err != nil {
		s.log.Error("coverage failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "coverage unavailable")
		return
	}
	rep.CannotSee = append(slices.DeleteFunc(rep.CannotSee, func(b coverage.Blind) bool {
		return b.ID == coverage.BlindExcluded
	}), coverage.Excluded(now, rows)...)
	// The honeypot entry counts every controller exclusion. A viewer may not
	// see them all, so for a viewer it states no count: a partial count, or
	// a zero, would tell them something false.
	if !canSeeHidden(r) {
		for i, b := range rep.CannotSee {
			if b.ID == coverage.BlindHoneypotUnread && b.Since != nil {
				rep.CannotSee[i] = coverage.HoneypotUnread(b.Subject, *b.Since, b.Detail, -1)
			}
		}
	}
	hist, err := s.sourceHistory(ctx, now)
	if err != nil {
		s.log.Error("coverage failed", "err", err)
		writeErr(w, http.StatusInternalServerError, "coverage unavailable")
		return
	}
	writeJSON(w, http.StatusOK, coverageResponse{Report: viewerCoverage(r, rep), History: hist})
}

// visibleExclusions is the exclusions the caller may see, from which the
// cannot-see list's exclusion entries are built. An operator sees every one; a viewer
// sees neither a hidden exclusion nor one whose target names a hidden
// device (viewerHidden, through the exclusion scope), as on the exclusions
// screen (2.0 U5, B2), and the count of
// single-device exclusions leaves them out.
func (s *Server) visibleExclusions(r *http.Request) ([]entity.Exclusion, error) {
	rows, err := s.store.ListExclusions(r.Context())
	if err != nil {
		return nil, err
	}
	if !canSeeHidden(r) {
		sc, err := s.exclusionScope(r)
		if err != nil {
			return nil, err
		}
		rows = slices.DeleteFunc(rows, func(e entity.Exclusion) bool {
			_, ok := sc.visible(e, nil)
			return !ok
		})
	}
	return rows, nil
}

// sourceHistory reads each collector's cycles over the last health window
// and the newest flapping or steady event about each.
func (s *Server) sourceHistory(ctx context.Context, now time.Time) ([]sourceHistory, error) {
	samples, err := s.store.ListCollectorSamples(ctx, now.Add(-health.DefaultWindow))
	if err != nil {
		return nil, err
	}
	by := map[string]*sourceHistory{}
	get := func(name string) *sourceHistory {
		h := by[name]
		if h == nil {
			h = &sourceHistory{Name: name}
			by[name] = h
		}
		return h
	}
	for _, x := range samples { // oldest first
		h := get(x.Collector)
		if h.From.IsZero() {
			h.From = x.At
		}
		if x.Count < 0 { // a cycle that could not read its devices
			h.Failed++
			continue
		}
		if h.Reads == 0 || x.Count < h.Min {
			h.Min = x.Count
		}
		if x.Count > h.Max {
			h.Max = x.Count
		}
		h.Reads++
		at := x.At
		h.LastGoodAt, h.LastGoodCount = &at, x.Count
	}
	evs, err := s.store.ListEvents(ctx, entity.EventFilter{
		Kinds: []string{entity.EventCollectorFlapping, entity.EventCollectorSteady}, Limit: 500,
	})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, e := range evs { // newest first
		if e.Target == "" || seen[e.Target] {
			continue
		}
		seen[e.Target] = true
		if e.Kind == entity.EventCollectorFlapping {
			h := get(e.Target)
			at := e.At
			h.Flapping, h.FlappingSince = true, &at
		}
	}
	out := make([]sourceHistory, 0, len(by))
	for _, h := range by {
		out = append(out, *h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
