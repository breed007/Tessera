// Package diff compares two views of the same observation log host by host.
//
// It exists so a change to classification can be reviewed as a list of hosts
// on a real network rather than as a feeling (plan-2.0 §1). One side is always
// this build's replay of the log; the other is either the entities stored
// beside that log or another build's replay of it.
//
// Everything here is ordered: hosts by identity key, fields in a fixed order,
// slices sorted. Two runs over the same input produce byte-identical output,
// which is what lets the JSON form be scripted against and diffed itself.
package diff

import (
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// SchemaVersion is the version of both JSON documents this package writes (the
// diff report and the replay that `-against` reads). Bump it on any change a
// script would notice: a renamed or removed key, or a changed meaning.
const SchemaVersion = 1

// Host is the part of a host that a diff compares, plus the identifiers used
// to recognize a host whose identity key changed.
type Host struct {
	Key              string   `json:"key"`
	DisplayName      string   `json:"display_name"`
	DeviceClass      string   `json:"device_class"`
	DeviceClassBy    string   `json:"device_class_by"`
	DeviceClassRules []string `json:"device_class_rules"`
	OS               string   `json:"os"`
	OSBy             string   `json:"os_by"`
	OSRules          []string `json:"os_rules"`
	OSVersion        string   `json:"os_version"`
	Model            string   `json:"model"`
	Confidence       int      `json:"confidence"`
	MACs             []string `json:"macs"`
	Addresses        []string `json:"addresses"`
}

// Thresholds are the reconcile settings a replay ran with. The half-life
// decides which value wins a contest (confidence decays with it), so two
// replays are comparable only when they used the same thresholds.
type Thresholds struct {
	StaleAfterSeconds         int64 `json:"stale_after_seconds"`
	FreeAfterSeconds          int64 `json:"free_after_seconds"`
	ConfidenceHalfLifeSeconds int64 `json:"confidence_half_life_seconds"`
}

// Replay is the machine-readable result of one build's replay of a log. It is
// what `tessera diff -replay` prints and what `-against` reads from the other
// binary, so its shape is a contract between builds.
type Replay struct {
	Schema       int        `json:"schema"`
	Build        string     `json:"build"`
	Now          time.Time  `json:"now"`
	Observations int64      `json:"observations"`
	Thresholds   Thresholds `json:"thresholds"`
	Hosts        []Host     `json:"hosts"`
}

// FromSnapshot reduces an entity snapshot to the compared view, sorted by key.
func FromSnapshot(snap entity.Snapshot) []Host {
	macs := map[int64][]string{}
	for _, i := range snap.Interfaces {
		macs[i.HostID] = append(macs[i.HostID], i.MAC)
	}
	addrs := map[int64][]string{}
	for _, a := range snap.Addresses {
		if a.HostID != nil {
			addrs[*a.HostID] = append(addrs[*a.HostID], a.IP)
		}
	}
	out := make([]Host, 0, len(snap.Hosts))
	for _, h := range snap.Hosts {
		out = append(out, normalize(Host{
			Key:              h.StableID,
			DisplayName:      h.DisplayName,
			DeviceClass:      h.DeviceClass,
			DeviceClassBy:    h.DeviceClassBy,
			DeviceClassRules: h.DeviceClassRules,
			OS:               h.OSGuess,
			OSBy:             h.OSGuessBy,
			OSRules:          h.OSGuessRules,
			OSVersion:        h.OSVersion,
			Model:            h.Model,
			Confidence:       h.Confidence,
			MACs:             macs[h.ID],
			Addresses:        addrs[h.ID],
		}))
	}
	sortHosts(out)
	return out
}

// normalize makes nil and empty slices identical and sorts the identifier
// lists, so a host read back from JSON compares equal to the one written. Rule
// lists keep their order: it is the order the rules voted in.
func normalize(h Host) Host {
	nonNil := func(s []string) []string {
		if s == nil {
			return []string{}
		}
		return s
	}
	h.DeviceClassRules = nonNil(h.DeviceClassRules)
	h.OSRules = nonNil(h.OSRules)
	h.MACs = nonNil(slices.Clone(h.MACs))
	h.Addresses = nonNil(slices.Clone(h.Addresses))
	sort.Strings(h.MACs)
	sort.Strings(h.Addresses)
	return h
}

func sortHosts(hs []Host) {
	sort.Slice(hs, func(i, j int) bool { return hs[i].Key < hs[j].Key })
}

// Field names, in the order a report lists them.
const (
	FieldDeviceClass = "device_class"
	FieldOS          = "os"
	FieldOSVersion   = "os_version"
	FieldModel       = "model"
	FieldDisplayName = "display_name"
	FieldConfidence  = "confidence"
	FieldMACs        = "macs"
)

// Change is one field that differs on one host. Old is the baseline (the
// stored entities or the other build), New is this build's replay. By and
// Rules are set only for the fields that record what decided them
// (device_class and os); the other fields carry no provenance in the schema.
type Change struct {
	Field    string   `json:"field"`
	Old      string   `json:"old"`
	New      string   `json:"new"`
	OldBy    string   `json:"old_by,omitempty"`
	NewBy    string   `json:"new_by,omitempty"`
	OldRules []string `json:"old_rules,omitempty"`
	NewRules []string `json:"new_rules,omitempty"`
}

// Changed is a host present on both sides under the same key.
type Changed struct {
	Key     string   `json:"key"`
	Changes []Change `json:"changes"`
}

// Rekeyed is a host whose identity key changed: it disappeared under one key
// and appeared under another, and the two share an identifier. MatchedBy is
// "mac" or "address"; Match is the shared value.
type Rekeyed struct {
	OldKey    string   `json:"old_key"`
	NewKey    string   `json:"new_key"`
	MatchedBy string   `json:"matched_by"`
	Match     string   `json:"match"`
	Changes   []Change `json:"changes"`
}

// Summary counts each kind of difference.
type Summary struct {
	Changed     int `json:"changed"`
	Rekeyed     int `json:"rekeyed"`
	Appeared    int `json:"appeared"`
	Disappeared int `json:"disappeared"`
}

// Report is the full comparison. It is also the JSON document `tessera diff
// -json` prints.
type Report struct {
	Schema   int    `json:"schema"`
	Baseline string `json:"baseline"` // "stored" or "against"
	// NotCompared names fields the baseline cannot speak to (a database written
	// before the column existed); they are left out rather than reported as
	// changed on every host.
	NotCompared  []string  `json:"not_compared"`
	Now          time.Time `json:"now"`
	Observations int64     `json:"observations"`
	// Thresholds and ThresholdsFrom say which reconcile settings the replay
	// used and where they came from (a config file path, or "built-in defaults").
	Thresholds     Thresholds `json:"thresholds"`
	ThresholdsFrom string     `json:"thresholds_from"`
	HostsBefore    int        `json:"hosts_before"`
	HostsAfter     int        `json:"hosts_after"`
	Summary        Summary    `json:"summary"`
	Changed        []Changed  `json:"changed"`
	Rekeyed        []Rekeyed  `json:"rekeyed"`
	Appeared       []Host     `json:"appeared"`
	Disappeared    []Host     `json:"disappeared"`
}

// Empty reports whether the two sides agree on every compared field.
func (r Report) Empty() bool {
	return len(r.Changed)+len(r.Rekeyed)+len(r.Appeared)+len(r.Disappeared) == 0
}

// Options control which fields are compared.
type Options struct {
	// SkipOSVersion and SkipProvenance leave out what an older baseline has no
	// column for.
	SkipOSVersion  bool
	SkipProvenance bool
}

// Compare diffs before (the baseline) against after (this build's replay).
// Hosts are matched by identity key first. Of the hosts left over, a vanished
// host and a new one are paired as a re-key only when they share a MAC, or
// failing that an address, and the pairing is one-to-one: an identifier shared
// by several candidates proves nothing and is left as appeared/disappeared.
func Compare(before, after []Host, opt Options) Report {
	r := Report{
		Schema:      SchemaVersion,
		NotCompared: []string{},
		HostsBefore: len(before),
		HostsAfter:  len(after),
		Changed:     []Changed{},
		Rekeyed:     []Rekeyed{},
		Appeared:    []Host{},
		Disappeared: []Host{},
	}
	if opt.SkipOSVersion {
		r.NotCompared = append(r.NotCompared, FieldOSVersion)
	}
	if opt.SkipProvenance {
		r.NotCompared = append(r.NotCompared, "provenance")
	}

	b := normalizedSorted(before)
	a := normalizedSorted(after)
	afterByKey := make(map[string]Host, len(a))
	for _, h := range a {
		afterByKey[h.Key] = h
	}
	beforeKeys := make(map[string]bool, len(b))
	var gone []Host
	for _, old := range b {
		beforeKeys[old.Key] = true
		cur, ok := afterByKey[old.Key]
		if !ok {
			gone = append(gone, old)
			continue
		}
		if cs := fieldChanges(old, cur, opt); len(cs) > 0 {
			r.Changed = append(r.Changed, Changed{Key: old.Key, Changes: cs})
		}
	}
	var fresh []Host
	for _, h := range a {
		if !beforeKeys[h.Key] {
			fresh = append(fresh, h)
		}
	}

	paired := pairRekeys(gone, fresh)
	usedOld, usedNew := map[string]bool{}, map[string]bool{}
	for _, p := range paired {
		usedOld[p.old.Key], usedNew[p.new.Key] = true, true
		r.Rekeyed = append(r.Rekeyed, Rekeyed{
			OldKey: p.old.Key, NewKey: p.new.Key,
			MatchedBy: p.by, Match: p.match,
			Changes: nonNilChanges(fieldChanges(p.old, p.new, opt)),
		})
	}
	sort.Slice(r.Rekeyed, func(i, j int) bool { return r.Rekeyed[i].OldKey < r.Rekeyed[j].OldKey })
	for _, h := range gone {
		if !usedOld[h.Key] {
			r.Disappeared = append(r.Disappeared, h)
		}
	}
	for _, h := range fresh {
		if !usedNew[h.Key] {
			r.Appeared = append(r.Appeared, h)
		}
	}
	r.Summary = Summary{
		Changed:     len(r.Changed),
		Rekeyed:     len(r.Rekeyed),
		Appeared:    len(r.Appeared),
		Disappeared: len(r.Disappeared),
	}
	return r
}

func normalizedSorted(in []Host) []Host {
	out := make([]Host, len(in))
	for i, h := range in {
		out[i] = normalize(h)
	}
	sortHosts(out)
	return out
}

func nonNilChanges(cs []Change) []Change {
	if cs == nil {
		return []Change{}
	}
	return cs
}

// fieldChanges lists the compared fields that differ, in report order. A rule
// list is compared as a set: two builds that agree on which rules voted have
// not changed the classification by listing them in another order.
func fieldChanges(old, cur Host, opt Options) []Change {
	var out []Change
	classify := func(field, ov, nv, oby, nby string, orules, nrules []string) {
		if opt.SkipProvenance {
			oby, nby, orules, nrules = "", "", nil, nil
		}
		if ov == nv && oby == nby && sameSet(orules, nrules) {
			return
		}
		out = append(out, Change{Field: field, Old: ov, New: nv,
			OldBy: oby, NewBy: nby, OldRules: orules, NewRules: nrules})
	}
	plain := func(field, ov, nv string) {
		if ov != nv {
			out = append(out, Change{Field: field, Old: ov, New: nv})
		}
	}
	classify(FieldDeviceClass, old.DeviceClass, cur.DeviceClass, old.DeviceClassBy, cur.DeviceClassBy, old.DeviceClassRules, cur.DeviceClassRules)
	classify(FieldOS, old.OS, cur.OS, old.OSBy, cur.OSBy, old.OSRules, cur.OSRules)
	if !opt.SkipOSVersion {
		plain(FieldOSVersion, old.OSVersion, cur.OSVersion)
	}
	plain(FieldModel, old.Model, cur.Model)
	plain(FieldDisplayName, old.DisplayName, cur.DisplayName)
	if old.Confidence != cur.Confidence {
		out = append(out, Change{Field: FieldConfidence, Old: strconv.Itoa(old.Confidence), New: strconv.Itoa(cur.Confidence)})
	}
	// The MACs a key owns are identity, not decoration: two hosts that trade
	// interfaces under the same keys have changed even if nothing else did.
	// Both lists are sorted by normalize; the values are comma-joined.
	if !slices.Equal(old.MACs, cur.MACs) {
		out = append(out, Change{Field: FieldMACs, Old: strings.Join(old.MACs, ","), New: strings.Join(cur.MACs, ",")})
	}
	return out
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := slices.Clone(a), slices.Clone(b)
	sort.Strings(x)
	sort.Strings(y)
	return slices.Equal(x, y)
}

type rekeyPair struct {
	old, new  Host
	by, match string
}

// pairRekeys matches vanished hosts to new ones, MACs first (a MAC is an
// identity; an address can be reused), then addresses among what is left.
func pairRekeys(gone, fresh []Host) []rekeyPair {
	var out []rekeyPair
	usedOld, usedNew := map[string]bool{}, map[string]bool{}
	goneByKey, freshByKey := indexByKey(gone), indexByKey(fresh)
	for _, by := range []string{"mac", "address"} {
		ids := func(h Host) []string {
			if by == "mac" {
				return h.MACs
			}
			return h.Addresses
		}
		// identifier -> keys holding it, on each side, among unpaired hosts.
		oldBy, newBy := map[string][]string{}, map[string][]string{}
		for _, h := range gone {
			if !usedOld[h.Key] {
				for _, id := range ids(h) {
					oldBy[id] = append(oldBy[id], h.Key)
				}
			}
		}
		for _, h := range fresh {
			if !usedNew[h.Key] {
				for _, id := range ids(h) {
					newBy[id] = append(newBy[id], h.Key)
				}
			}
		}
		// For each vanished host, the new hosts it shares an identifier with.
		cands := map[string]map[string]string{} // old key -> new key -> first shared id
		for id, olds := range oldBy {
			news := newBy[id]
			for _, o := range olds {
				for _, n := range news {
					// An address is evidence only where a MAC cannot speak. Two
					// hosts that both have MACs, none shared, are two devices
					// that held the same DHCP lease at different times.
					if by == "address" && len(goneByKey[o].MACs) > 0 && len(freshByKey[n].MACs) > 0 {
						continue
					}
					if cands[o] == nil {
						cands[o] = map[string]string{}
					}
					if prev, ok := cands[o][n]; !ok || id < prev {
						cands[o][n] = id
					}
				}
			}
		}
		// Reverse view, to insist on one-to-one.
		back := map[string]int{}
		for _, ns := range cands {
			for n := range ns {
				back[n]++
			}
		}
		olds := make([]string, 0, len(cands))
		for o := range cands {
			olds = append(olds, o)
		}
		sort.Strings(olds)
		for _, o := range olds {
			ns := cands[o]
			if len(ns) != 1 {
				continue
			}
			for n, id := range ns {
				if back[n] != 1 {
					continue
				}
				usedOld[o], usedNew[n] = true, true
				out = append(out, rekeyPair{old: goneByKey[o], new: freshByKey[n], by: by, match: id})
			}
		}
	}
	return out
}

func indexByKey(hs []Host) map[string]Host {
	m := make(map[string]Host, len(hs))
	for _, h := range hs {
		m[h.Key] = h
	}
	return m
}
