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

	// domainLabels is every label after the first in a registered hostname,
	// rebuilt with the scrub list.
	domainLabels map[string]bool

	// issuedIPs is every address handed out as a replacement. Text that
	// quotes one is ambiguous, so it never gets the version-word exemption.
	issuedIPs map[string]bool

	placeholders int // for identifiers no parser recognized

	// deviceIDs maps device identifiers (2.0 E4) to synthetic ones of the
	// same kind. A UDN, host key or certificate fingerprint names one device
	// as surely as its MAC does.
	deviceIDs map[string]string

	// scrub is the known-hostname list for the free-text pass, rebuilt lazily
	// after any new hostname is registered rather than re-sorted on every call.
	scrub      []scrubRule
	scrubStale bool

	// known is names registered through Know, and others through
	// KnowOthers, in the order given. otherKeys is the hosts keys only a
	// neighbor's name added; extraVocab is words added through Vocabulary.
	known      []string
	others     []string
	otherKeys  map[string]bool
	extraVocab map[string]bool
	ownVocab   map[string]bool // words of this fixture's own answers (ownVocabAttrs)
}

type scrubRule struct {
	orig  string // lower-cased
	repl  string
	vocab bool // a vocabulary word: matched only with a domain after it
	other bool // only a neighbor's name: not applied to answers (scrubOwn)
}

func NewRedactor() *Redactor {
	return &Redactor{
		macs: map[string]string{}, ips: map[string]string{}, hosts: map[string]string{},
		v4nets: map[string]int{}, v4next: map[string]int{},
		v6nets: map[string]int{}, v6next: map[string]int{},
		issuedIPs: map[string]bool{},
		deviceIDs: map[string]string{},
		otherKeys: map[string]bool{}, extraVocab: map[string]bool{}, ownVocab: map[string]bool{},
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
	// The expectation and merges name hosts too. A hostname that appears
	// only there (one an operator typed) must be known before any free text
	// is rewritten, or text quoting it passes through.
	for _, h := range f.Expect.Hosts {
		if v := h["stable_id"]; v != "" {
			r.stableID(v)
		}
		if v := h["hostname"]; v != "" {
			r.host(v)
		}
	}
	for _, m := range f.Merges {
		r.stableID(m.Secondary)
		r.stableID(m.Primary)
	}
	// Then the names the caller gave: this device's own first, then other
	// devices' hostnames and display names, which a banner on this device
	// can quote.
	for _, n := range r.known {
		r.host(n)
	}
	for _, o := range f.Observations {
		attr := observation.Attribute(o.Attribute)
		if classificationAttrs[attr] {
			r.Vocabulary(o.Value)
		}
		if ownVocabAttrs[attr] {
			addWords(r.ownVocab, o.Value)
		}
	}
	r.scrubStale = true
	for _, n := range r.others {
		r.other(n)
	}

	// Pass 1b — register every address that free text quotes anywhere in the
	// fixture, before anything is rewritten. The version-word exemption in
	// matchAddress applies only to quads the redactor has never seen, so
	// "version 198.51.100.5" in one banner must not survive because the same
	// address appears as a gateway in a LATER banner. The output is discarded;
	// the side effect is the registration.
	for _, o := range f.Observations {
		switch observation.Attribute(o.Attribute) {
		case observation.AttrIPBinding, observation.AttrHostname:
		default:
			r.scrubText(o.Value)
		}
	}
	r.scrubOwn(f.Description)
	r.scrubOwn(f.Note)
	// Map keys are walked in sorted order here and below: replacements are
	// numbered as they are issued, so map order would renumber them run to
	// run.
	for _, h := range f.Expect.Hosts {
		for _, k := range sortedKeys(h) {
			r.scrubOwn(h[k])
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
	// contributor typed. Both are free text, written by Tessera or by a
	// person, and other devices' names are not applied to them (scrubOwn).
	f.Description = r.scrubOwn(f.Description)
	f.Note = r.scrubOwn(f.Note)

	// Expectations name the same subjects and values, so they move with them.
	for i, m := range f.Merges {
		f.Merges[i] = Merge{Secondary: r.stableID(m.Secondary), Primary: r.stableID(m.Primary)}
	}
	for i, h := range f.Expect.Hosts {
		nh := make(map[string]string, len(h))
		for _, k := range sortedKeys(h) {
			v := h[k]
			switch k {
			case "stable_id":
				nh[k] = r.stableID(v)
			case "display_name", "notes", "tags":
				// Dropped above; asserting them would fail by construction.
			case "hostname":
				nh[k] = r.host(v)
			default:
				// An expected value is an answer (a class, an OS, a model),
				// often the operator's own words: other devices' names are
				// not applied to it.
				nh[k] = r.scrubOwn(v)
			}
		}
		f.Expect.Hosts[i] = nh
	}

	f.Redacted = true
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Know adds names of this device that its evidence may not contain but its
// free text can quote: a hostname or display name an operator typed. Each is
// replaced wherever it appears, like a hostname the fixture registers itself.
// A name shorter than three characters, or a number, is skipped: it
// identifies little and would rewrite ordinary words and figures.
func (r *Redactor) Know(names ...string) {
	r.known = appendNames(r.known, names)
}

// KnowOthers adds other devices' hostnames and display names, which a banner
// on this device can quote. They are numbered after the fixture's own names.
//
// A neighbor's name is weaker than the device's own in two ways. A name that
// is also a vocabulary word (a protocol, an OS, a vendor, a word in any
// class, OS, model or vendor value Tessera has seen) is replaced in free text
// only as a hostname with a domain after it, the way device-class words
// already are: a neighbor called "linux" or "synology" must not turn every
// "Linux" into host-3, while "linux.home" in a banner is still its name. And
// neighbors' names are never applied to answers (expected values, the
// description and note), which are written by a person or by Tessera.
func (r *Redactor) KnowOthers(names ...string) {
	r.others = appendNames(r.others, names)
}

// Vocabulary adds words that are evidence, not names: the classification
// values (OS, model, vendor, class, firmware) of the whole install. The
// fixture's own classification values are added automatically.
func (r *Redactor) Vocabulary(values ...string) {
	for _, v := range values {
		addWords(r.extraVocab, v)
	}
	r.scrubStale = true
}

// addWords adds a value, lower-cased, and each word in it to set.
func addWords(set map[string]bool, v string) {
	lv := strings.ToLower(strings.TrimSpace(v))
	if lv == "" {
		return
	}
	set[lv] = true
	for _, w := range strings.FieldsFunc(lv, func(c rune) bool { return !isWordRune(c) }) {
		set[w] = true
	}
}

// ownVocabAttrs are the answers whose words make even this device's own name
// a vocabulary word: a device named exactly what its OS, class or vendor is
// called carries nothing in that name beyond the answer. A model is left
// out, since a model string can carry its owner's name.
var ownVocabAttrs = map[observation.Attribute]bool{
	observation.AttrOSGuess:     true,
	observation.AttrOSVersion:   true,
	observation.AttrDeviceClass: true,
	observation.AttrOUIVendor:   true,
	observation.AttrDHCPVendor:  true,
}

func appendNames(dst, names []string) []string {
	for _, n := range names {
		n = strings.TrimSpace(n)
		if utf8.RuneCountInString(n) < 3 || isNumeric(n) {
			continue
		}
		dst = append(dst, n)
	}
	return dst
}

// other registers a neighbor's name, marking every key it adds as a
// neighbor's. A name the fixture already registered as its own stays its own.
func (r *Redactor) other(n string) {
	key := strings.ToLower(strings.TrimSpace(n))
	short, _, _ := strings.Cut(key, ".")
	_, hadKey := r.hosts[key]
	_, hadShort := r.hosts[short]
	r.host(n)
	if !hadKey {
		r.otherKeys[key] = true
	}
	if !hadShort {
		if _, ok := r.hosts[short]; ok {
			r.otherKeys[short] = true
		}
	}
}

// classificationAttrs carry answers, whose words are evidence (Vocabulary).
var classificationAttrs = map[observation.Attribute]bool{
	observation.AttrOSGuess:     true,
	observation.AttrOSVersion:   true,
	observation.AttrModel:       true,
	observation.AttrDeviceClass: true,
	observation.AttrOUIVendor:   true,
	observation.AttrFirmware:    true,
	observation.AttrDHCPVendor:  true,
}

// commonWords are words a banner or an answer uses as evidence that a
// network may also use as a device's name: protocols and services, operating
// systems, common server software, and this product's own name. A
// neighbor's name equal to one is a vocabulary word (KnowOthers).
var commonWords = func() map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(`
		tcp udp ip icmp arp ssh sftp ftp tftp http https smb cifs nfs afp rtsp rtp sip snmp mdns ssdp upnp
		dhcp dns ntp telnet rdp vnc ipp lpd mqtt ldap smtp imap pop3 tls ssl
		linux ubuntu debian windows macos osx ios ipados tvos watchos android chromeos freebsd openbsd netbsd
		darwin centos fedora rhel alpine arch raspbian openwrt ddwrt routeros proxmox truenas unraid dsm
		openssh dropbear nginx apache lighttpd samba busybox
		tessera`) {
		out[w] = true
	}
	return out
}()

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
	case observation.AttrDeviceID:
		return r.deviceID(v)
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
	r.issuedIPs[repl] = true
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
	case observation.IsDeviceIDKey(id):
		return r.deviceID(id)
	}
	return r.placeholder(id)
}

// deviceID replaces a device identifier with a synthetic one of the same kind,
// so a redacted fixture still keys hosts the way the original did: the same
// original always maps to the same replacement, and two originals never share
// one. Fingerprints are hashes of a counter, which no real key or certificate
// can collide with in practice; a UDN and a HomeKit id use reserved-looking
// values that read as invented.
func (r *Redactor) deviceID(id string) string {
	norm, err := observation.NormalizeDeviceID(id)
	if err != nil {
		return r.placeholder(id)
	}
	if got, ok := r.deviceIDs[norm]; ok {
		return got
	}
	n := len(r.deviceIDs) + 1
	kind, _, _ := strings.Cut(norm, ":")
	var repl string
	switch kind {
	case observation.IDKindUDN:
		repl = fmt.Sprintf("%s:00000000-0000-4000-8000-%012x", kind, n)
	case observation.IDKindHAP:
		repl = fmt.Sprintf("%s:02:00:00:00:%02x:%02x", kind, (n>>8)&0xff, n&0xff)
	case observation.IDKindSSH:
		repl = observation.SSHFingerprintID([]byte(fmt.Sprintf("redacted-%d", n)))
	default:
		repl = observation.TLSFingerprintID([]byte(fmt.Sprintf("redacted-%d", n)))
	}
	r.deviceIDs[norm] = repl
	return repl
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
	// Twice: the first pass registers every address in v, so a quad after a
	// version word is judged against the whole string, not just what came
	// before it. Only the second pass's output is kept.
	r.scan(v, true)
	return r.scan(v, true)
}

// scrubOwn is scrubText without other devices' names (KnowOthers): for
// answers written by a person or by Tessera, which name this device.
func (r *Redactor) scrubOwn(v string) string {
	if v == "" {
		return v
	}
	r.scan(v, false)
	return r.scan(v, false)
}

func (r *Redactor) scan(v string, others bool) string {
	r.rebuildScrub()
	var b strings.Builder
	for i := 0; i < len(v); {
		if !atWordStart(v, i) {
			// A registered IPv4 address glued to a word ("v198.51.100.5")
			// is still that address. Unregistered glued quads are left:
			// "v1.2.3.4" is far more often a version than an address.
			if repl, n, ok := r.matchGluedKnownIPv4(v, i); ok {
				b.WriteString(repl)
				i += n
				continue
			}
		} else {
			if repl, n, ok := r.matchKnownHost(v, i, others); ok {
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
func (r *Redactor) matchKnownHost(s string, i int, others bool) (string, int, bool) {
	for _, h := range r.scrub {
		if h.other && !others {
			continue
		}
		j, ok := foldedPrefix(s, i, h.orig)
		if !ok || !atWordEnd(s, j) {
			continue
		}
		labels := 0
		var lastLabel string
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
			labels++
			lastLabel = strings.ToLower(s[j+1 : k])
			j = k
		}
		if h.vocab {
			// The bare word is evidence; only its FQDN is an identifier. One
			// label after it is a domain only if it is one this fixture
			// uses or a common local suffix: "server.conf" is a file name.
			// Two or more labels are always treated as a domain.
			if labels == 0 || (labels == 1 && !r.domainLabels[lastLabel] && !localSuffixes[lastLabel]) {
				continue
			}
		}
		return h.repl, j - i, true
	}
	return "", 0, false
}

// foldedPrefix reports whether s, from byte i, starts with key (a lower-cased
// hostname), comparing rune by rune after lower-casing each rune of s. It
// returns where the match ends in s.
//
// Byte offsets cannot be compared directly: a rune and its lower-case form
// can differ in length. "İ" (U+0130) is two bytes and lowers to the one-byte
// "i", so "İSTANBUL-TV" was one byte longer than its key and never matched.
func foldedPrefix(s string, i int, key string) (int, bool) {
	j, k := i, 0
	for k < len(key) {
		if j >= len(s) {
			return 0, false
		}
		c, size := utf8.DecodeRuneInString(s[j:])
		low := strings.ToLower(string(c))
		if !strings.HasPrefix(key[k:], low) {
			return 0, false
		}
		j += size
		k += len(low)
	}
	return j, true
}

var (
	// The longest textual IPv6 address (eight groups with an embedded IPv4)
	// is 45 characters. Bounding the run keeps a long colon-separated blob
	// from costing quadratic time across its word starts.
	ipv6Run     = regexp.MustCompile(`^[0-9A-Fa-f:.]{1,64}`)
	zoneSuffix  = regexp.MustCompile(`^%[\pL\pN_.-]+`)
	ipv4Token   = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})`)
	macColon    = regexp.MustCompile(`^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}`)
	macDotted   = regexp.MustCompile(`^[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}`)
	macBareHex  = regexp.MustCompile(`^[0-9A-Fa-f]{12}`)
	digitBefore = regexp.MustCompile(`\d\.$`)
	// versionBefore is a version word ending right before the quad, with only
	// spaces or tabs and at most one ':' or '=' between, never a line break.
	// "v" and "fw" are not on the list: "fw" in a log usually means firewall,
	// and a bare "v" is too short to mean anything. Anchored at the end; the
	// leading class stands in for a word boundary.
	versionBefore = regexp.MustCompile(`(?i)(?:^|[^\pL\pN_])(?:version|firmware|ver|build|release)[ \t]*[:=]?[ \t]*$`)
)

// matchAddress matches an address-shaped token at s[i:] that was never
// registered as a subject, registers it, and returns its replacement. Every
// branch routes through r.ip or r.mac, so the same address quoted twice, or in
// two spellings, gets one replacement.
func (r *Redactor) matchAddress(s string, i int) (string, int, bool) {
	rest := s[i:]

	// IPv6 first: an IPv4-mapped address ends in a dotted quad that the IPv4
	// branch would otherwise take on its own.
	//
	// The run of address characters can overshoot the address: "fe80::1: down"
	// ends in a colon, and a sentence can end in a full stop. So the longest
	// prefix that parses wins, trying the whole run first and then cutting
	// back at each ':' or '.'. Through the first F2 build a trailing colon
	// failed the parse and passed the address through whole, and a link-local
	// address often embeds the interface's MAC.
	if m := ipv6Run.FindString(rest); strings.Count(m, ":") >= 2 {
		for end := len(m); end > 0; end-- {
			// Candidates end just before a separator (or at the end of the
			// run): a cut inside a group would leave a hex digit after it,
			// which atWordEnd rejects anyway.
			if end < len(m) && m[end] != ':' && m[end] != '.' {
				continue
			}
			cand := m[:end]
			if strings.Count(cand, ":") < 2 {
				break
			}
			if last := cand[len(cand)-1]; last == ':' || last == '.' {
				continue
			}
			addr, err := netip.ParseAddr(cand)
			if err != nil || !addr.Is6() || !atWordEnd(s, i+len(cand)) {
				continue
			}
			n := len(cand)
			// A zone ("%eth0") names an interface, which can be named after
			// a person as easily as a host can. It goes with the address.
			if z := zoneSuffix.FindString(rest[n:]); z != "" {
				n += len(z)
			}
			return r.ip(cand), n, true
		}
	}

	// IPv4, including leading-zero octets (192.0.002.010), which
	// netip.ParseAddr rejects and the old sweep therefore passed through.
	//
	// One narrow exception: a quad directly after a version word ("firmware
	// 1.2.3.4", "version: 2.0.0.1") is a version, and rewriting it destroyed
	// evidence. The exemption never applies to an address the redactor knows
	// (a subject, an ip_binding, anything quoted elsewhere in the fixture, or
	// a replacement it issued): a known address is redacted everywhere.
	if canon, n, ok := ipv4At(s, i); ok {
		if !versionBefore.MatchString(s[:i]) || r.knownIPv4(canon) {
			return r.ip(canon), n, true
		}
	}

	// MACs: colon or dash separated, Cisco-dotted (aaaa.bbbb.cccc), and bare
	// 12-hex.
	//
	// A bare run of 12 DECIMAL digits is ambiguous: a serial number, a
	// timestamp, or a MAC whose nibbles happen to be decimal (about one in
	// 280, and several real OUIs are). Treating it as a MAC kept its first six
	// digits as the "OUI", leaking half a serial. Requiring a hex letter would
	// leak the decimal MACs instead. So it is redacted, but to a placeholder
	// that keeps nothing.
	for _, re := range []*regexp.Regexp{macColon, macDotted, macBareHex} {
		m := re.FindString(rest)
		if m == "" || !atWordEnd(s, i+len(m)) {
			continue
		}
		in := m
		if re == macBareHex {
			if isNumeric(m) {
				return r.placeholder(m), len(m), true
			}
			in = m[0:2] + ":" + m[2:4] + ":" + m[4:6] + ":" + m[6:8] + ":" + m[8:10] + ":" + m[10:12]
		}
		return r.mac(in), len(m), true
	}
	return "", 0, false
}

// ipv4At parses a dotted quad at s[i:], allowing leading zeros, and returns
// its canonical form and length. A quad that is part of a longer dotted run
// (an SNMP OID, a four-part version inside a longer one) is not an address.
func ipv4At(s string, i int) (string, int, bool) {
	m := ipv4Token.FindStringSubmatch(s[i:])
	if m == nil || digitBefore.MatchString(s[:i]) {
		return "", 0, false
	}
	end := i + len(m[0])
	if !atWordEnd(s, end) || (end+1 < len(s) && s[end] == '.' && s[end+1] >= '0' && s[end+1] <= '9') {
		return "", 0, false
	}
	var oct [4]int
	for k := 0; k < 4; k++ {
		n, _ := strconv.Atoi(m[k+1])
		if n > 255 {
			return "", 0, false
		}
		oct[k] = n
	}
	return fmt.Sprintf("%d.%d.%d.%d", oct[0], oct[1], oct[2], oct[3]), len(m[0]), true
}

func (r *Redactor) knownIPv4(canon string) bool {
	_, registered := r.ips[canon]
	return registered || r.issuedIPs[canon]
}

// matchGluedKnownIPv4 matches a registered IPv4 address that starts right
// after a letter, where no word boundary exists.
func (r *Redactor) matchGluedKnownIPv4(s string, i int) (string, int, bool) {
	if s[i] < '0' || s[i] > '9' {
		return "", 0, false
	}
	prev, _ := utf8.DecodeLastRuneInString(s[:i])
	if !unicode.IsLetter(prev) {
		return "", 0, false
	}
	canon, n, ok := ipv4At(s, i)
	if !ok || !r.knownIPv4(canon) {
		return "", 0, false
	}
	return r.ip(canon), n, true
}

// rebuildScrub refreshes the known-hostname list, longest original first so
// "nas-backup" is tried before "nas". Addresses are not listed: matchAddress
// recognizes every address by shape and maps it through the same tables.
//
// A hostname that is also a device-class vocabulary word ("printer",
// "router") is replaced where it is a hostname, but in free text only as the
// first label of a dotted name: "NAS.smithfamily.example" is an identifier,
// while the bare word is evidence. Rewriting the bare word corrupted text
// ("router / gateway" became "host-3 / gateway") and identified nobody.
func (r *Redactor) rebuildScrub() {
	if !r.scrubStale && r.scrub != nil {
		return
	}
	r.scrub = r.scrub[:0]
	r.domainLabels = map[string]bool{}
	for orig := range r.hosts {
		if _, domain, ok := strings.Cut(strings.TrimPrefix(orig, "?"), "."); ok {
			for _, l := range strings.Split(domain, ".") {
				r.domainLabels[l] = true
			}
		}
	}
	for orig, repl := range r.hosts {
		if strings.HasPrefix(orig, "?") {
			continue // placeholder keys are not real tokens to search for
		}
		other := r.otherKeys[orig]
		// Protocol, OS and software words are vocabulary for any name: a
		// device called "ubuntu" or "debian" carries its installer's
		// default, which identifies nobody, and "Ubuntu" in its banner and
		// OS is evidence. The install's own words (extraVocab) apply only to
		// neighbors' names: a word in some model or vendor string may be a
		// person's name, and this device's own name is what redaction is for.
		// A dotted name is a hostname with its domain already, never a word.
		vocab := vocabulary[orig] || !strings.Contains(orig, ".") && allWords(orig, func(w string) bool {
			return vocabulary[w] || commonWords[w] || r.ownVocab[w] || (other && r.extraVocab[w])
		})
		r.scrub = append(r.scrub, scrubRule{orig: orig, repl: repl, vocab: vocab, other: other})
	}
	sort.Slice(r.scrub, func(i, j int) bool {
		if len(r.scrub[i].orig) != len(r.scrub[j].orig) {
			return len(r.scrub[i].orig) > len(r.scrub[j].orig)
		}
		return r.scrub[i].orig < r.scrub[j].orig
	})
	r.scrubStale = false
}

// allWords reports whether s has at least one word and every word in it is
// one vocab accepts. "home assistant" is vocabulary when both words are;
// "nas-02" is not, because "02" is no word of any answer.
func allWords(s string, vocab func(string) bool) bool {
	ws := strings.FieldsFunc(s, func(c rune) bool { return !isWordRune(c) })
	for _, w := range ws {
		if !vocab(w) {
			return false
		}
	}
	return len(ws) > 0
}

// localSuffixes are the one-label domains home networks commonly use.
var localSuffixes = map[string]bool{
	"local": true, "lan": true, "home": true, "internal": true, "localdomain": true,
	"intranet": true, "corp": true, "arpa": true,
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
