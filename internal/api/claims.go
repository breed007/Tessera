package api

import (
	"sort"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/naming"
	"github.com/breed007/Tessera/internal/observation"
)

// Claims (2.0 U3) are what the device ledger is built from: for each thing
// Tessera says about a device, the value it holds, which sources said what and
// when, how sure they were, and the rules behind an inferred answer. They are
// derived from the same observations the host read already loads, so a claim
// can never say something the provenance trail does not.

// Claim kinds, in the order the ledger shows them.
const (
	claimKind     = "kind"
	claimModel    = "model"
	claimVendor   = "vendor"
	claimOS       = "os"
	claimFirmware = "firmware"
	claimIdentity = "identity"
	claimName     = "name"
	claimAddress  = "address"
)

// sourceOUIRegistry names the offline registry of hardware-address blocks,
// which the reconciler reads when no collector reported a maker. It is not an
// observation source; it appears only as a claim's "by".
const sourceOUIRegistry = "oui_registry"

// maxAddressClaims caps the per-address claims; the addresses list in the
// host read carries the rest.
const maxAddressClaims = 16

// Claim is one statement about a device and the evidence for it.
type Claim struct {
	Kind string `json:"kind"`
	// Value is what Tessera holds. Empty means it holds nothing for this kind,
	// even if sources said something (a component name, say, is no model).
	Value string `json:"value"`
	// Detail qualifies the value: the release for os, the identifier's kind
	// for identity (mac, ip, udn, hap, sshfp, tlsfp), the state for address.
	Detail string `json:"detail,omitempty"`
	// By is the source whose answer is held. "inferred" means the inference
	// layer, and Rules names the rules that voted for it.
	By    string   `json:"by,omitempty"`
	Rules []string `json:"rules,omitempty"`
	// Confidence is 0-100 for the held value, 0 when nothing scores it. For
	// whichever of kind and os the reconciler scored (see confidenceOwner) it
	// is the reconciler's own figure, decayed with age, so it can reach 0;
	// otherwise, and for a value an operator set, it is the highest
	// confidence a source stated for the held value.
	Confidence int `json:"confidence"`
	// FirstSeen and LastSeen bound the evidence for the held value.
	FirstSeen *time.Time `json:"first_seen,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	// Sources lists every source that said something about this claim, one
	// entry per (source, value), the held value's first.
	Sources []ClaimSource `json:"sources"`
	// Conflict is an open disagreement on this claim: one with no recorded
	// resolution and no source-precedence setting that settles it.
	Conflict *ClaimConflict `json:"conflict,omitempty"`
}

// ClaimSource is what one source said for a claim.
type ClaimSource struct {
	Source     string    `json:"source"`
	Value      string    `json:"value"`
	Agrees     bool      `json:"agrees"`     // the value is the one held
	Count      int       `json:"count"`      // observations behind it
	Confidence int       `json:"confidence"` // highest the source stated
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
}

// ClaimConflict is an open disagreement between two sources.
type ClaimConflict struct {
	Attribute string `json:"attribute"`
	ValueA    string `json:"value_a"`
	SourceA   string `json:"source_a"`
	ValueB    string `json:"value_b"`
	SourceB   string `json:"source_b"`
	// Identity is true when the disagreement is about what the device is,
	// the one the mosaic marks with a chipped tile.
	Identity bool `json:"identity"`
}

// claimOfConflict maps a conflicted attribute to the claim it belongs to.
var claimOfConflict = map[string]string{
	string(observation.AttrDeviceClass): claimKind,
	string(observation.AttrModel):       claimModel,
	string(observation.AttrOUIVendor):   claimVendor,
	string(observation.AttrOSGuess):     claimOS,
	string(observation.AttrFirmware):    claimFirmware,
	string(observation.AttrHostname):    claimName,
	string(observation.AttrDisplayName): claimName,
}

// claimSources groups observations by (source, value).
type claimSources struct {
	held string
	by   map[[2]string]*ClaimSource
}

func newClaimSources(held string) *claimSources {
	return &claimSources{held: held, by: map[[2]string]*ClaimSource{}}
}

func (g *claimSources) add(source, value string, conf int, at time.Time) {
	if value == "" {
		return
	}
	k := [2]string{source, value}
	cs := g.by[k]
	if cs == nil {
		cs = &ClaimSource{Source: source, Value: value, Agrees: g.held != "" && value == g.held, FirstSeen: at, LastSeen: at}
		g.by[k] = cs
	}
	cs.Count++
	if conf > cs.Confidence {
		cs.Confidence = conf
	}
	if at.Before(cs.FirstSeen) {
		cs.FirstSeen = at
	}
	if at.After(cs.LastSeen) {
		cs.LastSeen = at
	}
}

// claim turns the groups into a Claim: sources ordered held value first, then
// most recent; By (when not already decided) is the agreeing source an
// operator would trust most (their own word, then the surest, then the
// latest); Confidence the highest an agreeing source stated.
func (g *claimSources) claim(kind, by string) Claim {
	c := Claim{Kind: kind, Value: g.held, By: by, Sources: make([]ClaimSource, 0, len(g.by))}
	for _, cs := range g.by {
		c.Sources = append(c.Sources, *cs)
	}
	sort.SliceStable(c.Sources, func(i, j int) bool {
		a, b := c.Sources[i], c.Sources[j]
		if a.Agrees != b.Agrees {
			return a.Agrees
		}
		if !a.LastSeen.Equal(b.LastSeen) {
			return a.LastSeen.After(b.LastSeen)
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.Value < b.Value
	})
	var best *ClaimSource
	for i := range c.Sources {
		s := &c.Sources[i]
		if !s.Agrees {
			continue
		}
		if s.Confidence > c.Confidence {
			c.Confidence = s.Confidence
		}
		if c.FirstSeen == nil || s.FirstSeen.Before(*c.FirstSeen) {
			t := s.FirstSeen
			c.FirstSeen = &t
		}
		if c.LastSeen == nil || s.LastSeen.After(*c.LastSeen) {
			t := s.LastSeen
			c.LastSeen = &t
		}
		if best == nil || betterSource(*s, *best) {
			best = s
		}
	}
	if c.By == "" && best != nil {
		c.By = best.Source
	}
	return c
}

func betterSource(a, b ClaimSource) bool {
	am, bm := a.Source == string(observation.SourceManual), b.Source == string(observation.SourceManual)
	if am != bm {
		return am
	}
	if a.Confidence != b.Confidence {
		return a.Confidence > b.Confidence
	}
	return a.LastSeen.After(b.LastSeen)
}

// buildClaims derives a host's claims from what the host read already holds:
// the host, its interfaces and addresses (addresses most current first), its
// observations, and the open conflicts on any subject.
func buildClaims(h entity.Host, ifaces []entity.Interface, addrs []entity.Address, obs []observation.Observation, open []entity.Conflict) []Claim {
	byAttr := func(held string, attrs map[observation.Attribute]bool, norm func(o observation.Observation) string) *claimSources {
		g := newClaimSources(held)
		for _, o := range obs {
			if attrs[o.Attribute] {
				g.add(string(o.Source), norm(o), o.Confidence, o.ObservedAt)
			}
		}
		return g
	}
	// Values are compared as the reconciler holds them: as sent, unless it
	// rewrites them (a kind is normalized, a model cleaned). Trimming here
	// once made a value stored with a trailing space disagree with the very
	// source it came from, and comparing raw text after the reconciler began
	// cleaning models did the reverse.
	raw := func(o observation.Observation) string { return o.Value }
	one := func(a observation.Attribute) map[observation.Attribute]bool {
		return map[observation.Attribute]bool{a: true}
	}

	var out []Claim

	// Kind: normalized as the reconciler normalizes it, so "NAS" and "nas"
	// are one value here too.
	kind := byAttr(h.DeviceClass, one(observation.AttrDeviceClass), func(o observation.Observation) string {
		return deviceclass.Normalize(o.Value)
	}).claim(claimKind, h.DeviceClassBy)
	kind.Rules = h.DeviceClassRules
	owner := confidenceOwner(h)
	if owner == claimKind && kind.By != string(observation.SourceManual) {
		kind.Confidence = h.Confidence
	} else if kind.By == string(observation.SourceInferred) {
		// The host's figure belongs to the OS here, and the inference's own
		// figure is not kept: no number rather than a borrowed one.
		kind.Confidence = 0
	}
	out = append(out, kind)

	// Model: compared as the reconciler holds it. It cleans every model of
	// control and format characters and runs of space (naming.Clean) and
	// drops one that is then empty, and a component name is no candidate
	// (an operator's own entry is always believed).
	out = append(out, byAttr(h.Model, one(observation.AttrModel), func(o observation.Observation) string {
		v := naming.Clean(o.Value)
		if o.Source != observation.SourceManual && naming.IsComponent(v) {
			return ""
		}
		return v
	}).claim(claimModel, ""))

	// Vendor: the company name without its legal form, as stored.
	vendor := ""
	for _, i := range ifaces {
		if i.OUIVendor != "" {
			vendor = i.OUIVendor
			break
		}
	}
	vc := byAttr(vendor, one(observation.AttrOUIVendor), func(o observation.Observation) string {
		return naming.Vendor(o.Value)
	}).claim(claimVendor, "")
	if vc.Value != "" && vc.By == "" {
		vc.By = sourceOUIRegistry
	}
	out = append(out, vc)

	// Operating system. Its confidence is the host's only when the OS set it;
	// otherwise the highest an agreeing source stated.
	osc := byAttr(h.OSGuess, one(observation.AttrOSGuess), raw).claim(claimOS, h.OSGuessBy)
	osc.Detail = h.OSVersion
	osc.Rules = h.OSGuessRules
	if owner == claimOS && osc.By != string(observation.SourceManual) {
		osc.Confidence = h.Confidence
	}
	out = append(out, osc)

	if fw := byAttr(h.Firmware, one(observation.AttrFirmware), raw).claim(claimFirmware, ""); fw.Value != "" || len(fw.Sources) > 0 {
		out = append(out, fw)
	}

	out = append(out, identityClaim(h, obs))

	out = append(out, byAttr(h.DisplayName, map[observation.Attribute]bool{
		observation.AttrDisplayName: true, observation.AttrHostname: true,
	}, raw).claim(claimName, ""))

	for i, a := range addrs {
		if i == maxAddressClaims {
			break
		}
		g := newClaimSources(a.IP)
		for _, o := range obs {
			if (o.Attribute == observation.AttrIPBinding && o.Value == a.IP) || o.Subject == a.IP {
				g.add(string(o.Source), a.IP, o.Confidence, o.ObservedAt)
			}
		}
		c := g.claim(claimAddress, "")
		c.Detail = string(a.State)
		out = append(out, c)
	}

	for _, cf := range open {
		if cf.Subject != h.StableID {
			continue
		}
		kind, ok := claimOfConflict[cf.Attribute]
		if !ok {
			continue
		}
		for i := range out {
			if out[i].Kind == kind && out[i].Conflict == nil {
				out[i].Conflict = &ClaimConflict{
					Attribute: cf.Attribute,
					ValueA:    cf.ValueA, SourceA: cf.SourceA,
					ValueB: cf.ValueB, SourceB: cf.SourceB,
					Identity: identityConflict(cf),
				}
				break
			}
		}
	}
	return out
}

// confidenceOwner names the claim whose figure the reconciler stored in
// host.Confidence. It sets the field once, in this order: a kind a source
// stated, then an OS a source stated, then an inferred kind, then an inferred
// OS (reconcile/engine.go). Any other claim showing that number would be
// borrowing it.
func confidenceOwner(h entity.Host) string {
	stated := func(by string) bool { return by != "" && by != string(observation.SourceInferred) }
	switch {
	case h.DeviceClass != "" && stated(h.DeviceClassBy):
		return claimKind
	case h.OSGuess != "" && stated(h.OSGuessBy):
		return claimOS
	case h.DeviceClass != "":
		return claimKind
	case h.OSGuess != "":
		return claimOS
	}
	return ""
}

// identityClaim says what keys the device: a MAC, an identifier it publishes
// about itself (E4), or, failing both, its address. Its sources are the
// sources that saw the device under that key, and its time span is the
// device's own.
func identityClaim(h entity.Host, obs []observation.Observation) Claim {
	kind, value := "", h.StableID
	if i := strings.IndexByte(h.StableID, ':'); i >= 0 {
		kind = h.StableID[:i]
	}
	if kind == "mac" || kind == "ip" {
		value = stableIDValue(h.StableID)
	}
	g := newClaimSources(value)
	for _, o := range obs {
		switch {
		case kind == "mac" || kind == "ip":
			if o.Subject == value {
				g.add(string(o.Source), value, o.Confidence, o.ObservedAt)
			}
		case o.Attribute == observation.AttrDeviceID:
			if id, err := observation.NormalizeDeviceID(o.Value); err == nil {
				g.add(string(o.Source), id, o.Confidence, o.ObservedAt)
			}
		}
	}
	c := g.claim(claimIdentity, "")
	c.Detail = kind
	if !h.FirstSeen.IsZero() {
		t := h.FirstSeen
		c.FirstSeen = &t
	}
	if !h.LastSeen.IsZero() {
		t := h.LastSeen
		c.LastSeen = &t
	}
	return c
}
