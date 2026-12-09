package fixture

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/breed007/Tessera/internal/deviceclass"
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
// untouched because its parsers only recognized one shape each — a fixture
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
	macs  map[string]string // normalized original → replacement
	ips   map[string]string // canonical original → replacement
	hosts map[string]string // lower-cased original → replacement

	// Per-network counters, so a host index is O(1) rather than a rescan of
	// every address seen so far.
	v4nets, v4next map[string]int
	v6nets, v6next map[string]int

	placeholders int // for identifiers no parser recognized

	// scrub is the known-hostname list for the free-text pass, rebuilt lazily
	// after any new hostname is registered rather than re-sorted on every call.
	scrub      []scrubRule
	scrubStale bool
}

type scrubRule struct {
	orig string // lower-cased
	repl string
}

func NewRedactor() *Redactor {
	return &Redactor{
		macs: map[string]string{}, ips: map[string]string{}, hosts: map[string]string{},
		v4nets: map[string]int{}, v4next: map[string]int{},
		v6nets: map[string]int{}, v6next: map[string]int{},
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

	// The capture command writes a summary of the live entity into Description
	// (its model string can quote a hostname), and Note is whatever the
	// contributor typed. Both are free text.
	f.Description = r.scrubText(f.Description)
	f.Note = r.scrubText(f.Note)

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
	// The same machine is often named by its short name elsewhere ("nas" in
	// a NetBIOS reply, "nas.example.net" from DHCP). Register the first label
	// too, so free text quoting only the short name is still scrubbed. A
	// numeric label is skipped: aliasing "198" would rewrite every 198 in
	// every banner.
	if short, _, ok := strings.Cut(key, "."); ok && short != "" && !isNumeric(short) {
		if _, taken := r.hosts[short]; !taken {
			r.hosts[short] = repl
		}
	}
	r.scrubStale = true
	return repl
}

func isNumeric(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// placeholder replaces an identifier no parser recognized. Consistent within
// the fixture, and never the original.
func (r *Redactor) placeholder(orig string) string {
	key := "?" + strings.ToLower(orig)
	if got, ok := r.hosts[key]; ok {
		return got
	}
	r.placeholders++
	repl := fmt.Sprintf("redacted-%d", r.placeholders)
	r.hosts[key] = repl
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

// scrubText removes every identifier from free text in ONE left-to-right pass
// over the original string.
//
// At each word start it tries, in order: a known hostname (longest first), then
// an address-shaped token (IPv6, IPv4, MAC). A match is replaced and the scan
// continues AFTER it, so a replacement is never re-read. Earlier versions ran
// one rewrite per identifier in sequence, and a later rule could rewrite an
// earlier rule's output: with hosts "nas" → host-1 and a real host literally
// named "host-1" → host-2, "nas" ended up as host-2.
//
// Word boundaries are Unicode-aware (letters and digits of any script, plus
// '_'). Go's regexp \b is ASCII-only, so "küche-pc" never matched and passed
// through intact.
func (r *Redactor) scrubText(v string) string {
	if v == "" {
		return v
	}
	r.rebuildScrub()
	var b strings.Builder
	for i := 0; i < len(v); {
		if atWordStart(v, i) {
			if repl, n, ok := r.matchKnownHost(v, i); ok {
				b.WriteString(repl)
				i += n
				continue
			}
			if repl, n, ok := r.matchAddress(v, i); ok {
				b.WriteString(repl)
				i += n
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(v[i:])
		b.WriteString(v[i : i+size])
		i += size
	}
	return b.String()
}

func isWordRune(c rune) bool { return c == '_' || unicode.IsLetter(c) || unicode.IsDigit(c) }

func atWordStart(s string, i int) bool {
	if i == 0 {
		return true
	}
	c, _ := utf8.DecodeLastRuneInString(s[:i])
	return !isWordRune(c)
}

func atWordEnd(s string, j int) bool {
	if j >= len(s) {
		return true
	}
	c, _ := utf8.DecodeRuneInString(s[j:])
	return !isWordRune(c)
}

// matchKnownHost matches a registered hostname at s[i:], case-insensitively.
//
// A match swallows any DNS labels that follow it: when only the short name
// "nas" is known, "nas.smith.example" in a banner must not come out as
// "host-1.smith.example", because the domain is often the family name.
func (r *Redactor) matchKnownHost(s string, i int) (string, int, bool) {
	for _, h := range r.scrub {
		j := i + len(h.orig)
		if j > len(s) || !strings.EqualFold(s[i:j], h.orig) || !atWordEnd(s, j) {
			continue
		}
		for j < len(s) && s[j] == '.' {
			k := j + 1
			for k < len(s) {
				c, size := utf8.DecodeRuneInString(s[k:])
				if !isWordRune(c) && c != '-' {
					break
				}
				k += size
			}
			if k == j+1 {
				break // a trailing full stop, not a label
			}
			j = k
		}
		return h.repl, j - i, true
	}
	return "", 0, false
}

var (
	ipv6Run     = regexp.MustCompile(`^[0-9A-Fa-f:.]+`)
	ipv4Token   = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})`)
	macColon    = regexp.MustCompile(`^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}`)
	macDotted   = regexp.MustCompile(`^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}`)
	macBareHex  = regexp.MustCompile(`^[0-9A-Fa-f]{12}`)
	digitBefore = regexp.MustCompile(`\d\.$`)
)

// matchAddress matches an address-shaped token at s[i:] that was never
// registered as a subject, registers it, and returns its replacement. Every
// branch routes through r.ip or r.mac, so the same address quoted twice, or in
// two spellings, gets one replacement.
func (r *Redactor) matchAddress(s string, i int) (string, int, bool) {
	rest := s[i:]

	// IPv6 first: an IPv4-mapped address ends in a dotted quad that the IPv4
	// branch would otherwise take on its own.
	if m := ipv6Run.FindString(rest); strings.Count(m, ":") >= 2 {
		cand := strings.TrimRight(m, ".")
		if addr, err := netip.ParseAddr(cand); err == nil && addr.Is6() && atWordEnd(s, i+len(cand)) {
			return r.ip(cand), len(cand), true
		}
	}

	// IPv4, including leading-zero octets (192.0.002.010), which
	// netip.ParseAddr rejects and the old sweep therefore passed through. A
	// quad that is part of a longer dotted run (an SNMP OID, a version string)
	// is left alone.
	if m := ipv4Token.FindStringSubmatch(rest); m != nil && !digitBefore.MatchString(s[:i]) {
		end := i + len(m[0])
		if atWordEnd(s, end) && !(end+1 < len(s) && s[end] == '.' && s[end+1] >= '0' && s[end+1] <= '9') {
			var oct [4]int
			valid := true
			for k := 0; k < 4; k++ {
				n, _ := strconv.Atoi(m[k+1])
				valid = valid && n <= 255
				oct[k] = n
			}
			if valid {
				return r.ip(fmt.Sprintf("%d.%d.%d.%d", oct[0], oct[1], oct[2], oct[3])), len(m[0]), true
			}
		}
	}

	// MACs: colon or dash separated, Cisco-dotted (aaaa.bbbb.cccc), and bare
	// 12-hex. A bare 12-digit number is treated as a MAC too; a serial number
	// or a long counter in a banner is no less identifying.
	for _, re := range []*regexp.Regexp{macColon, macDotted, macBareHex} {
		m := re.FindString(rest)
		if m == "" || !atWordEnd(s, i+len(m)) {
			continue
		}
		in := m
		if re == macBareHex {
			in = m[0:2] + ":" + m[2:4] + ":" + m[4:6] + ":" + m[6:8] + ":" + m[8:10] + ":" + m[10:12]
		}
		return r.mac(in), len(m), true
	}
	return "", 0, false
}

// rebuildScrub refreshes the known-hostname list, longest original first so
// "nas-backup" is tried before "nas". Addresses are not listed: matchAddress
// recognizes every address by shape and maps it through the same tables.
//
// A hostname that is also a device-class vocabulary word ("printer",
// "router") is replaced where it is a hostname but not searched for in free
// text. Rewriting it there corrupted evidence ("router / gateway" became
// "host-3 / gateway"), and the word identifies nobody.
func (r *Redactor) rebuildScrub() {
	if !r.scrubStale && r.scrub != nil {
		return
	}
	r.scrub = r.scrub[:0]
	for orig, repl := range r.hosts {
		if strings.HasPrefix(orig, "?") || vocabulary[orig] {
			continue // placeholder keys are not real tokens to search for
		}
		r.scrub = append(r.scrub, scrubRule{orig: orig, repl: repl})
	}
	sort.Slice(r.scrub, func(i, j int) bool {
		if len(r.scrub[i].orig) != len(r.scrub[j].orig) {
			return len(r.scrub[i].orig) > len(r.scrub[j].orig)
		}
		return r.scrub[i].orig < r.scrub[j].orig
	})
	r.scrubStale = false
}

// vocabulary is every device-class value and every word in one, lower-cased.
var vocabulary = func() map[string]bool {
	out := map[string]bool{}
	for _, c := range deviceclass.All() {
		lc := strings.ToLower(c)
		out[lc] = true
		for _, w := range strings.FieldsFunc(lc, func(c rune) bool { return !isWordRune(c) }) {
			out[w] = true
		}
	}
	return out
}()
