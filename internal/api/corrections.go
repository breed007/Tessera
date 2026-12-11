package api

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/fixture"
)

// The correction feedback loop (2.0 E7): where the operator overrode what
// Tessera concluded, which rules that happens to most, and a report of one
// device's disagreement for an issue. All of it is read-only, so any
// authenticated user may see it.

// correctionHost is one device on which the operator overrode Tessera.
type correctionHost struct {
	HostID      int64              `json:"host_id"`
	StableID    string             `json:"stable_id"`
	DisplayName string             `json:"display_name,omitempty"`
	Overrides   []entity.Displaced `json:"overrides"`
}

// ruleRank counts how often one rule's verdict, or a collector's own when no
// rule decided it, was overridden.
type ruleRank struct {
	Rule       string   `json:"rule,omitempty"` // empty: the collector's verdict, not an inference rule
	Source     string   `json:"source"`
	Overrides  int      `json:"overrides"`
	Hosts      int      `json:"hosts"`
	Attributes []string `json:"attributes"`
}

type correctionsResponse struct {
	Overrides int              `json:"overrides"`
	Hosts     []correctionHost `json:"hosts"`
	Rules     []ruleRank       `json:"rules"`
}

// correctionsView is the entity layer as this caller may see it for the
// correction endpoints. A hidden device is never shown to a viewer, whatever
// the request asks, and a viewer's view carries no marks hidden devices
// leave on others (2.0 B1). An operator sees one when asking for it by id or
// with include_hidden=true, as on the other read endpoints.
func (s *Server) correctionsView(r *http.Request) (entity.Snapshot, error) {
	if r.URL.Query().Get("id") != "" {
		return s.entitiesFor(r)
	}
	return s.entities(r)
}

// visibleDisplaced groups the displaced verdicts by host, keeping only hosts
// in the view, in host id order.
func visibleDisplaced(snap entity.Snapshot, stableID string) []correctionHost {
	byID := map[int64]entity.Host{}
	for _, h := range snap.Hosts {
		byID[h.ID] = h
	}
	var out []correctionHost
	idx := map[int64]int{}
	for _, d := range snap.Displaced {
		h, ok := byID[d.HostID]
		if !ok || (stableID != "" && h.StableID != stableID) {
			continue
		}
		i, seen := idx[d.HostID]
		if !seen {
			i = len(out)
			idx[d.HostID] = i
			out = append(out, correctionHost{HostID: h.ID, StableID: h.StableID, DisplayName: h.DisplayName})
		}
		out[i].Overrides = append(out[i].Overrides, d)
	}
	return out
}

// rankRules counts overrides per inference rule, or per source where a
// collector's verdict was overridden, most overridden first. A verdict that
// several rules voted for counts once against each of them.
func rankRules(hosts []correctionHost) []ruleRank {
	type key struct{ rule, source string }
	ranks := map[key]*ruleRank{}
	hostSeen := map[key]map[int64]bool{}
	attrSeen := map[key]map[string]bool{}
	count := func(k key, hostID int64, attr string) {
		rr := ranks[k]
		if rr == nil {
			rr = &ruleRank{Rule: k.rule, Source: k.source}
			ranks[k] = rr
			hostSeen[k] = map[int64]bool{}
			attrSeen[k] = map[string]bool{}
		}
		rr.Overrides++
		if !hostSeen[k][hostID] {
			hostSeen[k][hostID] = true
			rr.Hosts++
		}
		if !attrSeen[k][attr] {
			attrSeen[k][attr] = true
			rr.Attributes = append(rr.Attributes, attr)
		}
	}
	for _, h := range hosts {
		for _, d := range h.Overrides {
			if len(d.Rules) == 0 {
				count(key{"", d.Source}, h.HostID, d.Attribute)
				continue
			}
			for _, rule := range d.Rules {
				count(key{rule, d.Source}, h.HostID, d.Attribute)
			}
		}
	}
	out := make([]ruleRank, 0, len(ranks))
	for _, rr := range ranks {
		sort.Strings(rr.Attributes)
		out = append(out, *rr)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Overrides != b.Overrides {
			return a.Overrides > b.Overrides
		}
		if a.Hosts != b.Hosts {
			return a.Hosts > b.Hosts
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Rule < b.Rule
	})
	return out
}

// handleCorrections serves GET /api/v1/corrections: every device on which
// the operator overrode Tessera, with what Tessera would have shown, and the
// rules ranked by how often they are overridden. id narrows it to one host.
func (s *Server) handleCorrections(w http.ResponseWriter, r *http.Request) {
	snap, err := s.correctionsView(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	hosts := visibleDisplaced(snap, strings.TrimSpace(r.URL.Query().Get("id")))
	resp := correctionsResponse{Hosts: hosts, Rules: rankRules(hosts)}
	if resp.Hosts == nil {
		resp.Hosts = []correctionHost{}
	}
	for _, h := range hosts {
		resp.Overrides += len(h.Overrides)
	}
	writeJSON(w, http.StatusOK, resp)
}

// mergesFor returns the merge links that fold some key into host: those
// whose primary is the host or one of its subjects, followed through chains
// (a key merged into a key that is itself merged into the host).
func mergesFor(host entity.Host, subjects []string, all []entity.HostMerge) []fixture.Merge {
	bare := func(k string) string {
		for _, p := range []string{"mac:", "ip:"} {
			if v, ok := strings.CutPrefix(k, p); ok {
				return v
			}
		}
		return k
	}
	into := map[string]bool{host.StableID: true, bare(host.StableID): true}
	for _, s := range subjects {
		into[s] = true
	}
	var out []fixture.Merge
	taken := map[string]bool{}
	for grew := true; grew; {
		grew = false
		for _, m := range all {
			if taken[m.Secondary] || !(into[m.Primary] || into[bare(m.Primary)]) {
				continue
			}
			taken[m.Secondary] = true
			into[m.Secondary], into[bare(m.Secondary)] = true, true
			out = append(out, fixture.Merge{Secondary: m.Secondary, Primary: m.Primary})
			grew = true
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Secondary < out[j].Secondary })
	return out
}

// handleCorrectionReport serves GET /api/v1/corrections/report?id=…: a
// redacted fixture of one device's evidence and the issue text describing
// where Tessera and the operator disagree. download=fixture or download=issue
// returns that part as a file instead. Nothing is sent anywhere; the caller
// decides what to do with it.
func (s *Server) handleCorrectionReport(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id (a host's stable id) is required")
		return
	}
	snap, err := s.correctionsView(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	host, ok := findHost(snap, id)
	if !ok {
		writeErr(w, http.StatusNotFound, "no such host")
		return
	}
	hosts := visibleDisplaced(snap, id)
	if len(hosts) == 0 {
		writeErr(w, http.StatusNotFound, "the operator has not overridden Tessera on this device, so there is nothing to report")
		return
	}
	obs, err := s.store.ForSubjects(r.Context(), append(snap.SubjectsForHost(host.ID), host.StableID))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !canSeeHidden(r) {
		// A host now on a hidden device's last-known address would otherwise
		// carry that device's rows into the fixture, as on the host endpoint.
		hidden, err := s.hiddenSubjects(r)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		obs = withoutSubjects(obs, hidden)
	}
	cs := make([]fixture.Correction, 0, len(hosts[0].Overrides))
	for _, d := range hosts[0].Overrides {
		cs = append(cs, fixture.Correction{
			Attribute: d.Attribute, Operator: d.Manual, Tessera: d.Value,
			Source: d.Source, Confidence: d.Confidence, Rules: d.Rules,
		})
	}
	merges, err := s.store.ListMerges(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Every name the install knows, hidden devices included: the redactor
	// removes them, so knowing more only ever removes more.
	all, err := s.store.LoadEntities(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	var known []string
	for _, h := range all.Hosts {
		known = append(known, h.DisplayName)
	}
	if ns, ok := s.store.(interface {
		KnownNames(context.Context) ([]string, error)
	}); ok {
		names, err := ns.KnownNames(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		known = append(known, names...)
	}
	rep := fixture.NewReport(fixture.ReportInput{
		StableID:     host.StableID,
		Observations: obs,
		Merges:       mergesFor(host, snap.SubjectsForHost(host.ID), merges),
		Corrections:  cs,
		Known:        known,
		Version:      s.version,
	})

	switch r.URL.Query().Get("download") {
	case "":
		writeJSON(w, http.StatusOK, rep)
	case "fixture":
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.json"`, rep.Name))
		writeJSON(w, http.StatusOK, rep.Fixture)
	case "issue":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.md"`, rep.Name))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(rep.Issue))
	default:
		writeErr(w, http.StatusBadRequest, "download must be fixture or issue")
	}
}
