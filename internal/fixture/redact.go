package fixture

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/breed007/Tessera/internal/netid"
	"github.com/breed007/Tessera/internal/observation"
)

// Redaction of captured fixtures.
//
// A fixture from somebody's network is a floor plan of their home. Hostnames
// carry family members' names, an IoT subnet enumerates what is in which room,
// and a MAC is a permanent, globally unique hardware identifier. Asking
// contributors for fixtures without redacting them would build a public intake
// funnel for exactly that data, so redaction is the DEFAULT and not an option
// somebody has to remember.
//
// THE ONE RULE: NOTHING IDENTIFYING PASSES THROUGH. An identifier the redactor
// does not understand is replaced with a placeholder, never returned as-is. The
// first version of this file passed IPv6 addresses and non-colon MACs through
// untouched because its parsers only recognised one shape each — a fixture
// marked redacted:true that still carried a contributor's ISP prefix. Every
// branch below now ends in a replacement.
//
// WHAT IS KEPT, AND WHY. Redaction has to preserve everything identification
// actually reasons about, or the fixture stops testing anything:
//
//   - The OUI (first three octets of a MAC) is kept. It names the vendor, which
//     is a real identification signal, and it is shared by millions of devices.
//     The device-specific half is what makes a MAC an identifier, and that is
//     replaced. Keeping the OUI also keeps the locally-administered bit, so a
//     randomized MAC is still randomized after redaction (§6 still applies).
//   - Subnet STRUCTURE is kept. Which addresses share a network changes how the
//     reconciler groups them, so addresses are renumbered into documentation
//     ranges with their grouping intact: IPv4 by /24, IPv6 by /64.
//   - Mappings are consistent within a fixture. If a MAC bound an address before
//     redaction, the redacted MAC binds the redacted address after it — and the
//     same identifier quoted inside a banner is rewritten to the same
//     replacement. A bijective rename preserves every relationship the fold
//     depends on.
//
// WHAT IS DISCARDED. Operator annotations — display names, notes, tags — are
// dropped outright rather than renamed. They are free text written by a human
// about their own home, they carry no identification signal, and there is no
// safe way to rewrite prose.

// Redactor rewrites identifiers consistently across one fixture.
type Redactor struct {
	macs  map[string]string // normalised original → replacement
	ips   map[string]string // canonical original → replacement
	hosts map[string]string // lower-cased original → replacement

	// Per-network counters, so a host index is O(1) rather than a rescan of
	// every address seen so far.
	v4nets, v4next map[string]int
	v6nets, v6next map[string]int

	placeholders int // for identifiers no parser recognised

	// issued is every replacement this redactor has handed out. The free-text
	// sweep consults it so a value it already rewrote to 10.10.0.1 is not
	// mistaken for a fresh address and rewritten again.
	issued map[string]bool

	// scrub is the compiled free-text rewriter, rebuilt lazily after any new
	// identifier is registered rather than re-sorted on every call.
	scrub      []scrubRule
	scrubStale bool
}

type scrubRule struct {
	re   *regexp.Regexp
	repl string
}

func NewRedactor() *Redactor {
	return &Redactor{
		macs: map[string]string{}, ips: map[string]string{}, hosts: map[string]string{},
		v4nets: map[string]int{}, v4next: map[string]int{},
		v6nets: map[string]int{}, v6next: map[string]int{},
		issued: map[string]bool{},
	}
}

// droppedAttributes are operator annotations: free text about a person's own
// home, with no identification value. Renaming prose is not safe, so it goes.
var droppedAttributes = map[observation.Attribute]bool{
	observation.AttrDisplayName: true,
	observation.AttrNotes:       true,
	observation.AttrTags:        true,
}

// Redact scrubs a fixture in place and marks it redacted.
//
// Order matters: identifiers are mapped first so that the scrub of free-text
// values further down has the full set of originals to remove.
func (r *Redactor) Redact(f *Fixture) {
	// Pass 1 — assign replacements for every identifier the fixture mentions.
	for _, o := range f.Observations {
		switch observation.SubjectType(o.SubjectType) {
		case observation.SubjectMAC:
			r.mac(o.Subject)
		case observation.SubjectIPv4, observation.SubjectIPv6:
			r.ip(o.Subject)
		}
		switch observation.Attribute(o.Attribute) {
		case observation.AttrIPBinding:
			r.ip(o.Value)
		case observation.AttrHostname:
			r.host(o.Value)
		case observation.AttrSwitchPort:
			if i := strings.LastIndex(o.Value, "/"); i > 0 {
				r.mac(o.Value[:i])
			}
		}
	}

	// Pass 2 — rewrite.
	out := make([]Observation, 0, len(f.Observations))
	for _, o := range f.Observations {
		if droppedAttributes[observation.Attribute(o.Attribute)] {
			continue
		}
		o.Subject = r.subject(observation.SubjectType(o.SubjectType), o.Subject)
		o.Value = r.value(observation.Attribute(o.Attribute), o.Value)
		out = append(out, o)
	}
	f.Observations = out

	// Expectations name the same subjects and values, so they move with them.
	for i, h := range f.Expect.Hosts {
		nh := make(map[string]string, len(h))
		for k, v := range h {
			switch k {
			case "stable_id":
				nh[k] = r.stableID(v)
			case "display_name", "notes", "tags":
				// Dropped above; asserting them would fail by construction.
			case "hostname":
				nh[k] = r.host(v)
			default:
				nh[k] = r.scrubText(v)
			}
		}
		f.Expect.Hosts[i] = nh
	}

	f.Redacted = true
}

func (r *Redactor) subject(t observation.SubjectType, s string) string {
	switch t {
	case observation.SubjectMAC:
		return r.mac(s)
	case observation.SubjectIPv4, observation.SubjectIPv6:
		return r.ip(s)
	case observation.SubjectHost:
		return r.stableID(s)
	}
	return r.scrubText(s)
}

func (r *Redactor) value(attr observation.Attribute, v string) string {
	switch attr {
	case observation.AttrIPBinding:
		return r.ip(v)
	case observation.AttrHostname:
		return r.host(v)
	case observation.AttrSwitchPort:
		// "<switch-mac>/<port>" — the MAC half is an identifier.
		if i := strings.LastIndex(v, "/"); i > 0 {
			return r.mac(v[:i]) + v[i:]
		}
		return r.scrubText(v)
	}
	// Everything else is free text that may quote an identifier — a service
	// banner or an SSDP LOCATION commonly does.
	return r.scrubText(v)
}

// mac keeps the OUI and replaces the device half with a per-fixture counter.
// A string that does not parse as a MAC is replaced with a placeholder rather
// than passed through — the shape of the input is not a reason to leak it.
func (r *Redactor) mac(m string) string {
	m = strings.TrimSpace(m)
	if m == "" {
		return m
	}
	norm, err := netid.NormalizeMAC(m)
	if err != nil {
		return r.placeholder(m)
	}
	if got, ok := r.macs[norm]; ok {
		return got
	}
	n := len(r.macs) + 1
	repl := fmt.Sprintf("%s:00:%02x:%02x", netid.OUI(norm), n/256, n%256)
	r.macs[norm] = repl
	r.issued[repl] = true
	r.scrubStale = true
	return repl
}

// ip renumbers into a documentation range, preserving which addresses shared a
// network. IPv4 keeps its /24 grouping under 10.10.0.0/16; IPv6 keeps its /64
// grouping under 2001:db8::/32 (RFC 3849). Anything unparseable becomes a
// placeholder.
func (r *Redactor) ip(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return r.placeholder(s)
	}
	addr = addr.Unmap()
	key := addr.String()
	if got, ok := r.ips[key]; ok {
		return got
	}

	var repl string
	if addr.Is4() {
		b := addr.As4()
		prefix := fmt.Sprintf("%d.%d.%d", b[0], b[1], b[2])
		netIdx, ok := r.v4nets[prefix]
		if !ok {
			netIdx = len(r.v4nets)
			r.v4nets[prefix] = netIdx
		}
		r.v4next[prefix]++
		host := r.v4next[prefix]
		// 10.10.N.H, spilling into the next second octet past 256 networks.
		repl = fmt.Sprintf("10.%d.%d.%d", 10+netIdx/256, netIdx%256, host%256)
	} else {
		b := addr.As16()
		prefix := fmt.Sprintf("%x", b[:8]) // the /64
		netIdx, ok := r.v6nets[prefix]
		if !ok {
			netIdx = len(r.v6nets)
			r.v6nets[prefix] = netIdx
		}
		r.v6next[prefix]++
		host := r.v6next[prefix]
		repl = fmt.Sprintf("2001:db8:%x::%x", netIdx, host)
	}
	r.ips[key] = repl
	r.issued[repl] = true
	r.scrubStale = true
	return repl
}

// host maps a hostname to host-N, case-insensitively — the same machine is
// reported as "nas.local" by mDNS and "NAS" by NetBIOS, and those must not
// become two different placeholders.
func (r *Redactor) host(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return h
	}
	key := strings.ToLower(h)
	if got, ok := r.hosts[key]; ok {
		return got
	}
	repl := fmt.Sprintf("host-%d", len(r.hosts)+1)
	r.hosts[key] = repl
	r.issued[repl] = true
	r.scrubStale = true
	return repl
}

// placeholder replaces an identifier no parser recognised. Consistent within
// the fixture, and never the original.
func (r *Redactor) placeholder(orig string) string {
	key := "?" + strings.ToLower(orig)
	if got, ok := r.hosts[key]; ok {
		return got
	}
	r.placeholders++
	repl := fmt.Sprintf("redacted-%d", r.placeholders)
	r.hosts[key] = repl
	r.issued[repl] = true
	r.scrubStale = true
	return repl
}

// stableID rewrites the reconciler's identity key, which embeds a MAC or IP.
func (r *Redactor) stableID(id string) string {
	switch {
	case strings.HasPrefix(id, "mac:"):
		return "mac:" + r.mac(strings.TrimPrefix(id, "mac:"))
	case strings.HasPrefix(id, "ip:"):
		return "ip:" + r.ip(strings.TrimPrefix(id, "ip:"))
	}
	return r.placeholder(id)
}

// Tokens that look like identifiers but were never registered as a subject —
// an address quoted only inside a banner. Rewritten via the same maps so the
// result stays consistent with everything else in the fixture.
var (
	ipv4Token = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	macToken  = regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b`)
)

// scrubText removes every known identifier from free text, then sweeps for
// address-shaped tokens that were never registered as subjects.
//
// Known identifiers are matched longest-first so "nas" cannot corrupt
// "nas-backup" before the longer name has had its turn, case-insensitively so
// "NAS" in a NetBIOS banner is caught, and on word boundaries so "nas" does
// not fire inside "dynasty" and 10.0.0.1 does not fire inside 10.0.0.10.
func (r *Redactor) scrubText(v string) string {
	if v == "" {
		return v
	}
	r.rebuildScrub()
	for _, rule := range r.scrub {
		v = rule.re.ReplaceAllString(v, rule.repl)
	}
	// Anything still address-shaped was never a subject; register and replace
	// it now so the same token elsewhere maps identically.
	v = ipv4Token.ReplaceAllStringFunc(v, func(tok string) string {
		if r.issued[tok] {
			return tok // already a replacement; leave it
		}
		if _, err := netip.ParseAddr(tok); err != nil {
			return tok
		}
		return r.ip(tok)
	})
	v = macToken.ReplaceAllStringFunc(v, func(tok string) string {
		if norm, err := netid.NormalizeMAC(tok); err == nil && r.issued[norm] {
			return tok
		}
		return r.mac(tok)
	})
	return v
}

// rebuildScrub compiles the known-identifier rewrite rules, longest original
// first. Done once per batch of registrations, not once per value.
func (r *Redactor) rebuildScrub() {
	if !r.scrubStale && r.scrub != nil {
		return
	}
	type pair struct{ orig, repl string }
	var pairs []pair
	for orig, repl := range r.hosts {
		if strings.HasPrefix(orig, "?") {
			continue // placeholder keys are not real tokens to search for
		}
		pairs = append(pairs, pair{orig, repl})
	}
	for orig, repl := range r.ips {
		pairs = append(pairs, pair{orig, repl})
	}
	for orig, repl := range r.macs {
		pairs = append(pairs, pair{orig, repl})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if len(pairs[i].orig) != len(pairs[j].orig) {
			return len(pairs[i].orig) > len(pairs[j].orig)
		}
		return pairs[i].orig < pairs[j].orig
	})
	r.scrub = r.scrub[:0]
	for _, p := range pairs {
		r.scrub = append(r.scrub, scrubRule{
			re:   regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(p.orig) + `\b`),
			repl: p.repl,
		})
	}
	r.scrubStale = false
}
