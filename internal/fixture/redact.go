package fixture

import (
	"fmt"
	"sort"
	"strings"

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
// WHAT IS KEPT, AND WHY. Redaction has to preserve everything identification
// actually reasons about, or the fixture stops testing anything:
//
//   - The OUI (first three octets of a MAC) is kept. It names the vendor, which
//     is a real identification signal, and it is shared by millions of devices.
//     The device-specific half is what makes a MAC an identifier, and that is
//     replaced.
//   - Subnet STRUCTURE is kept. Which addresses share a network changes how the
//     reconciler groups them, so addresses are renumbered into documentation
//     ranges with their grouping intact rather than randomised.
//   - Mappings are consistent within a fixture. If a MAC bound an address before
//     redaction, the redacted MAC binds the redacted address after it. A
//     bijective rename preserves every relationship the fold depends on.
//
// WHAT IS DISCARDED. Operator annotations — display names, notes, tags — are
// dropped outright rather than renamed. They are free text written by a human
// about their own home, they carry no identification signal, and there is no
// safe way to rewrite prose.

// Redactor rewrites identifiers consistently across one fixture.
type Redactor struct {
	macs  map[string]string
	ips   map[string]string
	hosts map[string]string
	nets  map[string]int // /24 prefix → assigned index, so grouping survives
}

func NewRedactor() *Redactor {
	return &Redactor{
		macs:  map[string]string{},
		ips:   map[string]string{},
		hosts: map[string]string{},
		nets:  map[string]int{},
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
// values further down has the full set of original hostnames to remove.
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
	return s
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
		return v
	}
	// Everything else is free text that may quote a hostname — a service banner
	// commonly does.
	return r.scrubText(v)
}

// mac keeps the OUI and replaces the device half with a per-fixture counter.
func (r *Redactor) mac(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	if m == "" {
		return m
	}
	if got, ok := r.macs[m]; ok {
		return got
	}
	parts := strings.Split(m, ":")
	n := len(r.macs) + 1
	repl := m
	if len(parts) == 6 {
		repl = fmt.Sprintf("%s:%s:%s:00:%02x:%02x", parts[0], parts[1], parts[2], n/256, n%256)
	}
	r.macs[m] = repl
	return repl
}

// ip renumbers into 10.10.N.H, preserving which addresses shared a network.
func (r *Redactor) ip(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if got, ok := r.ips[s]; ok {
		return got
	}
	octets := strings.Split(s, ".")
	repl := s
	if len(octets) == 4 {
		prefix := strings.Join(octets[:3], ".")
		netIdx, ok := r.nets[prefix]
		if !ok {
			netIdx = len(r.nets)
			r.nets[prefix] = netIdx
		}
		// Host index counted within its own network, so two hosts on different
		// subnets cannot collide.
		host := 1
		for orig, mapped := range r.ips {
			if strings.HasPrefix(orig, prefix+".") {
				_ = mapped
				host++
			}
		}
		repl = fmt.Sprintf("10.10.%d.%d", netIdx, host)
	}
	r.ips[s] = repl
	return repl
}

func (r *Redactor) host(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return h
	}
	if got, ok := r.hosts[h]; ok {
		return got
	}
	repl := fmt.Sprintf("host-%d", len(r.hosts)+1)
	r.hosts[h] = repl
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
	return id
}

// scrubText removes any original hostname that leaked into free text — a
// service banner quoting the machine's own name is the common case.
//
// Longest first, so replacing "nas" cannot corrupt "nas-backup" before the
// longer name has had its turn.
func (r *Redactor) scrubText(v string) string {
	if v == "" || len(r.hosts) == 0 {
		return v
	}
	names := make([]string, 0, len(r.hosts))
	for orig := range r.hosts {
		names = append(names, orig)
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, orig := range names {
		if orig != "" && strings.Contains(v, orig) {
			v = strings.ReplaceAll(v, orig, r.hosts[orig])
		}
	}
	return v
}
