package reconcile

import (
	"sort"
	"strings"
)

// Generic inference: a last-pass layer that derives a device class and an
// operating system for
// hosts the high-confidence collectors (UniFi, SNMP, SSDP, Fingerbank) left
// unclassified. It combines several weak-but-cheap signals — open ports, service
// banners, OUI vendor, hostname, DHCP vendor-class (option 60), and the TCP
// behavioral fingerprint — and votes.
//
// Confidence follows §6 (honest confidence with provenance): it scales with how
// many INDEPENDENT signal categories agree, not with raw vote weight. One lone
// signal stays low; three independent signals that agree are genuinely
// trustworthy and may reach the high band. This is safe because inference only
// ever fills a gap — it runs solely when an authoritative collector left the
// attribute empty (see engine.snapshot) — so a real classification is never
// overridden regardless of the number we attach here.

// inferInput is everything the inference layer looks at for one host.
type inferInput struct {
	openPorts   []int
	banners     []string
	vendor      string
	hostname    string
	dhcpVendor  string // DHCP option 60 vendor-class id, e.g. "android-dhcp-13", "MSFT 5.0"
	tcpBehavior string // rst_immediate | silent_drop | icmp_unreachable
	// statedOS is the host's operating system as a source stronger than an
	// open port reported it: empty when there is none, or when the only OS is
	// a port-only guess. See osRules.
	statedOS string
}

// inferResult is the derived classification. A confidence of 0 means "no signal".
type inferResult struct {
	deviceClass string
	osGuess     string
	deviceConf  int
	osConf      int
	// The rules behind each answer, so the engine can record why.
	deviceRules []string
	osRules     []string
	// fired is every rule that cast a vote, for either answer and for any
	// candidate, sorted. Rule coverage (rules.go) counts these: a rule that
	// matched the evidence fired, whether or not its candidate won.
	fired []string
}

// signal categories — confidence scales with how many DISTINCT categories agree.
const (
	catPort       = "port"
	catVendor     = "vendor"
	catHostname   = "hostname"
	catBanner     = "banner"
	catDHCPVendor = "dhcp" // matches the "dhcp:" rule-id prefix; the two must not drift
	catTCP        = "tcp"
	catOS         = "os"
)

// tally accumulates the votes for one candidate value: the weight, the set of
// distinct signal categories that contributed (the provenance that drives
// confidence), and WHICH RULES voted for it.
//
// The rule list is what makes a wrong answer actionable. Without it the engine
// can say a device was inferred to be a camera but not why, and "my doorbell is
// misidentified" is a bug report. With it the answer is "the camera-vendor rule
// fired before anything more specific could" — which is a patch.
type tally struct {
	weight int
	cats   map[string]bool
	rules  []string
}

// voter collects weighted, provenance-tagged votes for a set of candidates.
type voter map[string]*tally

// add records one rule's vote. rule is a stable identifier of the form
// "<category>:<name>" — stable because it is what an issue will quote and what a
// contributor will grep for.
func (v voter) add(candidate, category, rule string, weight int) {
	if candidate == "" {
		return
	}
	t := v[candidate]
	if t == nil {
		t = &tally{cats: map[string]bool{}}
		v[candidate] = t
	}
	t.weight += weight
	t.cats[category] = true
	// One rule can be reached from two categories (applyAppleFamily fires from
	// both the vendor and the hostname switch). Both votes count toward
	// confidence; the rule is listed once.
	for _, have := range t.rules {
		if have == rule {
			return
		}
	}
	t.rules = append(t.rules, rule)
}

// winner returns the highest-weighted candidate (deterministic tie-break by
// name), its confidence derived from the count of distinct categories, and the
// rules that produced it.
func (v voter) winner() (string, int, []string) {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	best, bestW := "", 0
	for _, k := range keys {
		if v[k].weight > bestW {
			best, bestW = k, v[k].weight
		}
	}
	if best == "" {
		return "", 0, nil
	}
	return best, voteConfidence(len(v[best].cats), v[best].weight), v[best].rules
}

// portRule is one open-port vote. Ports are evidence, not identity (2.0 E3):
// a port rule votes in the port category only, and one category alone never
// reaches observation.ConfidentBand (see voteConfidence), so an open port can
// support a verdict but never make one. TestPortOnlyRulesStayBelowTheBand
// audits every entry.
type portRule struct {
	name        string // stable rule id, "port:<name>"
	ports       []int  // fires when any of these is open
	alsoNeeds   []int  // and, when set, any of these too
	class       string
	classWeight int
	os          string
	osWeight    int
}

// portRules is the open-port rule table. The order is the order the votes
// were cast in before the table existed, so rule lists read the same.
var portRules = []portRule{
	{name: "port:printing", ports: []int{9100, 515, 631}, class: "printer", classWeight: 2},
	{name: "port:rtsp", ports: []int{554, 8554, 37777}, class: "camera", classWeight: 1},
	{name: "port:plex", ports: []int{32400}, class: "server", classWeight: 2},
	{name: "port:smb", ports: []int{445, 139}, class: "computer", classWeight: 1, os: "Windows", osWeight: 2},
	{name: "port:rdp", ports: []int{3389}, os: "Windows", osWeight: 2},
	{name: "port:ssh", ports: []int{22}, class: "computer", classWeight: 1, os: "Linux / Unix", osWeight: 1},
	{name: "port:lockdownd", ports: []int{62078}, class: "mobile device", classWeight: 2, os: "iOS", osWeight: 2},
	{name: "port:mqtt-coap", ports: []int{1883, 8883, 5683}, class: "IoT device", classWeight: 1},
	{name: "port:nfs-dsm", ports: []int{2049, 111, 5000, 5001}, class: "NAS", classWeight: 1},
	{name: "port:sip", ports: []int{5060, 5061}, class: "VoIP device", classWeight: 1},
	{name: "port:dns-plus-web", ports: []int{53}, alsoNeeds: []int{80, 443}, class: "router / gateway", classWeight: 1},
}

// votePorts casts the open-port votes. Every one is in the port category, so
// however many fire, open ports alone are one category of evidence.
//
// implied is the class the host's stated operating system allows (see
// osRules), or "" when it allows any. A port rule whose class contradicts it
// casts no vote: an open port is evidence, and a stronger source's report of
// what the device runs outweighs it. lockdownd answers on Macs, watches and
// TVs as well as on phones, so without this a Mac with the port open was
// shown as a mobile device.
func votePorts(dev, os voter, rules []portRule, has func(...int) bool, implied string) {
	for _, r := range rules {
		if !has(r.ports...) || (len(r.alsoNeeds) > 0 && !has(r.alsoNeeds...)) {
			continue
		}
		if implied != "" && r.class != "" && r.class != implied {
			continue
		}
		if r.class != "" {
			dev.add(r.class, catPort, r.name, r.classWeight)
		}
		if r.os != "" {
			os.add(r.os, catPort, r.name, r.osWeight)
		}
	}
}

// infer is the inference layer the fold calls. It is a variable only so a test
// can plant a rule change and check that `tessera diff` reports exactly the
// hosts it touches; nothing outside tests assigns it.
var infer = inferIdentity

// inferIdentity votes a device class and OS from the available weak signals.
func inferIdentity(in inferInput) inferResult {
	dev := voter{}
	os := voter{}

	// ── open ports ──────────────────────────────────────────────────────────
	portset := map[int]bool{}
	for _, p := range in.openPorts {
		portset[p] = true
	}
	has := func(ps ...int) bool {
		for _, p := range ps {
			if portset[p] {
				return true
			}
		}
		return false
	}
	implied := impliedClass(in.statedOS)
	votePorts(dev, os, portRules, has, implied)

	// ── stated operating system ─────────────────────────────────────────────
	// An operating system that ships on one kind of device only says what the
	// device is.
	for _, r := range osRules {
		if r.class == implied {
			dev.add(r.class, catOS, r.name, 2)
			break
		}
	}

	// ── OUI vendor ──────────────────────────────────────────────────────────
	v := strings.ToLower(in.vendor)
	h := normalizeHost(in.hostname)
	switch {
	case containsAny(v, "ubiquiti", "unifi"):
		dev.add("network gear", catVendor, "vendor:ubiquiti", 2)
	case containsAny(v, "raspberry"):
		dev.add("computer", catVendor, "vendor:raspberry-pi", 2)
		os.add("Linux", catVendor, "vendor:raspberry-pi", 2)
	case containsAny(v, "apple"):
		// Apple OUI alone is a weak OS hint; the family resolver below sharpens it
		// into a device class when the hostname/services give a model cue.
		applyAppleFamily(dev, os, h, catVendor)
	case containsAny(v, "espressif", "tuya", "shelly", "sonoff", "tasmota"):
		dev.add("IoT device", catVendor, "vendor:iot-chipset", 2)
	case containsAny(v, "ring", "amcrest", "hikvision", "dahua", "axis comm", "reolink", "wyze", "eufy", "ezviz", "lorex", "nest labs", "google nest"):
		dev.add("camera", catVendor, "vendor:camera-maker", 2)
	case containsAny(v, "sonos"):
		dev.add("speaker", catVendor, "vendor:sonos", 2)
	case containsAny(v, "synology", "qnap"):
		dev.add("NAS", catVendor, "vendor:nas-maker", 2)
	case containsAny(v, "roku", "nvidia", "tcl", "vizio"):
		dev.add("media / TV device", catVendor, "vendor:tv-maker", 2)
	case containsAny(v, "amazon"):
		dev.add("media / TV device", catVendor, "vendor:amazon", 1) // Fire TV / Echo — ambiguous, weak
	case containsAny(v, "google"):
		dev.add("media / TV device", catVendor, "vendor:google", 1) // Chromecast / Home — ambiguous, weak
	case containsAny(v, "hewlett", "epson", "canon", "brother", "lexmark"):
		dev.add("printer", catVendor, "vendor:printer-maker", 2)
	case containsAny(v, "signify", "philips", "wiz", "lifx", "texas instruments"):
		dev.add("IoT device", catVendor, "vendor:lighting", 1)
	case containsAny(v, "dell", "lenovo", "asustek", "gigabyte", "micro-star", "intel corp"):
		dev.add("computer", catVendor, "vendor:pc-maker", 1)
	}

	// ── hostname ────────────────────────────────────────────────────────────
	// Matched against a separator-stripped form (joined) for product names, plus
	// the token list for short, ambiguous tokens — so "Apple TV 4K", "Ring
	// Floodlight", "esp32-node-01" and "studiombp14" all resolve.
	switch {
	case h.joinedHas("iphone", "ipad", "ipod"):
		dev.add("mobile device", catHostname, "hostname:apple-mobile", 2)
		os.add("iOS", catHostname, "hostname:apple-mobile", 2)
	case h.joinedHas("appletv", "homepod", "macbook", "mbp", "imac", "macmini", "macpro"):
		applyAppleFamily(dev, os, h, catHostname)
	case h.joinedHas("android", "galaxy", "pixel", "oneplus"):
		dev.add("mobile device", catHostname, "hostname:android", 2)
		os.add("Android", catHostname, "hostname:android", 2)
	case h.joinedHas("desktop", "win") || h.hasTok("pc"):
		os.add("Windows", catHostname, "hostname:windows", 1)
		dev.add("computer", catHostname, "hostname:windows", 1)
	case h.joinedHas("printer", "laserjet", "officejet", "envy"):
		dev.add("printer", catHostname, "hostname:printer", 1)
	case h.joinedHas("camera", "doorbell", "floodlight", "ring", "nestcam", "wyze"):
		dev.add("camera", catHostname, "hostname:camera", 1)
	case h.joinedHas("roku", "firetv", "chromecast", "shield") || h.hasTok("tv"):
		dev.add("media / TV device", catHostname, "hostname:media", 1)
	case h.joinedHas("synology", "qnap", "truenas", "nas"):
		dev.add("NAS", catHostname, "hostname:nas", 1)
	case h.joinedHas("raspberry", "raspberrypi", "rpi"):
		dev.add("computer", catHostname, "hostname:raspberry-pi", 1)
		os.add("Linux", catHostname, "hostname:raspberry-pi", 1)
	case h.joinedHas("esp32", "esp8266", "espressif", "shelly", "sonoff", "tasmota"):
		dev.add("IoT device", catHostname, "hostname:esp-iot", 2)
	}

	// ── DHCP vendor-class (option 60) ─────────────────────────────────────────
	// Plain-text and highly diagnostic; the strongest offline signal after a
	// first-party fingerprint. (Option 55, the parameter-request list, is best
	// matched by the Fingerbank local DB, which is keyed on it.)
	classifyDHCPVendor(dev, os, in.dhcpVendor)

	// ── service banners ─────────────────────────────────────────────────────
	for _, b := range in.banners {
		lb := strings.ToLower(b)
		switch {
		case containsAny(lb, "ubuntu", "debian", "raspbian"):
			os.add("Linux", catBanner, "banner:linux-distro", 1)
		case containsAny(lb, "microsoft", "iis", "win64", "win32"):
			os.add("Windows", catBanner, "banner:microsoft", 1)
		case containsAny(lb, "openwrt"):
			os.add("Linux (OpenWrt)", catBanner, "banner:openwrt", 1)
			dev.add("router / gateway", catBanner, "banner:openwrt", 1)
		case containsAny(lb, "mikrotik", "routeros"):
			dev.add("router / gateway", catBanner, "banner:routeros", 1)
		case containsAny(lb, "darwin"):
			os.add("macOS", catBanner, "banner:darwin", 1)
		}
	}

	// ── TCP behavioral fingerprint (genuinely weak; corroboration only) ─────
	switch in.tcpBehavior {
	case "silent_drop":
		// A silent drop says the host is firewalled or embedded. That is a
		// statement about TCP behavior, not about what the device IS, and the
		// vocabulary has no class for it — so it contributes nothing here.
		_ = dev
	case "rst_immediate":
		// A general-purpose OS with no host firewall — only nudge an OS guess we
		// already have some other reason to believe.
		if len(os) > 0 {
			keys := make([]string, 0, len(os))
			for k := range os {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			os.add(keys[0], catTCP, "tcp:rst-nudge", 1)
		}
	}

	var res inferResult
	res.fired = firedRules(dev, os)
	if c, conf, rules := dev.winner(); c != "" {
		res.deviceClass, res.deviceConf, res.deviceRules = c, conf, rules
	}
	if c, conf, rules := os.winner(); c != "" {
		res.osGuess, res.osConf, res.osRules = c, conf, rules
	}
	return res
}

// osRule maps an operating system that ships on one kind of device only to
// that kind. The family is the first word of the OS name in lower case, so
// "macOS 15.1" matches "macos". Operating systems that run on more than one
// kind of device (Linux, Windows, Android) are not listed.
type osRule struct {
	name   string // stable rule id, "os:<family>"
	family string
	class  string
}

var osRules = []osRule{
	{name: "os:macos", family: "macos", class: "computer"},
	{name: "os:watchos", family: "watchos", class: "wearable"},
	{name: "os:tvos", family: "tvos", class: "media / TV device"},
}

// impliedClass returns the device class an operating system name allows, or
// "" when it allows any. A combined guess such as "macOS / iOS" allows any.
func impliedClass(osName string) string {
	s := strings.ToLower(strings.TrimSpace(osName))
	if strings.Contains(s, "/") {
		return ""
	}
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	for _, r := range osRules {
		if f[0] == r.family {
			return r.class
		}
	}
	return ""
}

// firedRules is the sorted set of rules that voted in any of the voters.
func firedRules(vs ...voter) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range vs {
		for _, t := range v {
			for _, r := range t.rules {
				if !seen[r] {
					seen[r] = true
					out = append(out, r)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// applyAppleFamily turns an Apple cue (vendor or hostname) into the most specific
// device class + OS the hostname supports, defaulting to a Mac. cat names the
// signal category so multi-signal agreement is counted honestly.
func applyAppleFamily(dev, os voter, h hostName, cat string) {
	switch {
	case h.joinedHas("appletv"):
		dev.add("media / TV device", cat, "apple:tv", 2)
		os.add("tvOS", cat, "apple:tv", 2)
	case h.joinedHas("homepod"):
		dev.add("speaker", cat, "apple:homepod", 2)
	case h.joinedHas("iphone", "ipad", "ipod"):
		dev.add("mobile device", cat, "apple:mobile", 2)
		os.add("iOS", cat, "apple:mobile", 2)
	case h.joinedHas("macbook", "mbp", "imac", "macmini", "macpro") || h.hasTok("mac"):
		dev.add("computer", cat, "apple:mac", 2)
		os.add("macOS", cat, "apple:mac", 2)
	default:
		// Apple OUI with no model cue: weak OS hint only.
		os.add("macOS / iOS", cat, "apple:unknown-model", 1)
	}
}

// classifyDHCPVendor maps a DHCP option-60 vendor-class id to a class/OS. The
// strings are stable, plain-text, and device-defined.
func classifyDHCPVendor(dev, os voter, vendorClass string) {
	s := strings.ToLower(strings.TrimSpace(vendorClass))
	if s == "" {
		return
	}
	switch {
	case containsAny(s, "android"):
		dev.add("mobile device", catDHCPVendor, "dhcp:android", 2)
		os.add("Android", catDHCPVendor, "dhcp:android", 2)
	case containsAny(s, "msft"):
		os.add("Windows", catDHCPVendor, "dhcp:msft", 2)
		dev.add("computer", catDHCPVendor, "dhcp:msft", 1)
	case containsAny(s, "dhcpcd"):
		os.add("Linux", catDHCPVendor, "dhcp:dhcpcd", 1)
	case containsAny(s, "udhcp"):
		// BusyBox udhcp — overwhelmingly embedded Linux.
		os.add("Linux", catDHCPVendor, "dhcp:udhcp-busybox", 1)
		dev.add("IoT device", catDHCPVendor, "dhcp:udhcp-busybox", 1)
	case containsAny(s, "esp", "espressif"):
		dev.add("IoT device", catDHCPVendor, "dhcp:espressif", 2)
	case containsAny(s, "ring"):
		dev.add("camera", catDHCPVendor, "dhcp:ring", 2)
	case containsAny(s, "roku"):
		dev.add("media / TV device", catDHCPVendor, "dhcp:roku", 2)
	case containsAny(s, "amazon", "fireos", "fire os"):
		dev.add("media / TV device", catDHCPVendor, "dhcp:amazon", 1)
	case containsAny(s, "google", "chromecast"):
		dev.add("media / TV device", catDHCPVendor, "dhcp:google", 1)
	case containsAny(s, "hue", "philips"):
		dev.add("IoT device", catDHCPVendor, "dhcp:philips-hue", 2)
	case containsAny(s, "sonos"):
		dev.add("speaker", catDHCPVendor, "dhcp:sonos", 2)
	case containsAny(s, "ubnt", "ubiquiti"):
		dev.add("network gear", catDHCPVendor, "dhcp:ubiquiti", 2)
	case containsAny(s, "hewlett", "hp "):
		dev.add("printer", catDHCPVendor, "dhcp:hp-printer", 1)
	}
}

// voteConfidence maps the count of distinct contributing signal categories (and,
// as a secondary nudge, the raw weight) to a confidence. Confidence scales with
// independent agreement (§6): a single category stays in the LOW/MEDIUM bands; a
// genuine multi-signal consensus may reach the HIGH band. Inference only fills
// gaps, so this never overrides an authoritative collector.
//
// A single category never reaches observation.ConfidentBand, which is what
// keeps open ports (one category) from making a confident verdict alone. It
// is a variable only so the port audit can plant a mapping that breaks that
// and check it is caught; nothing outside tests assigns it.
var voteConfidence = categoryConfidence

func categoryConfidence(categories, weight int) int {
	switch {
	case categories >= 3:
		return 80 // three independent signals agree → high
	case categories == 2 && weight >= 4:
		return 72 // two strong independent signals agree → high
	case categories == 2:
		return 60 // two signals agree → medium-high
	case weight >= 2:
		return 45 // one weight-2 signal → medium
	default:
		return 30 // one weak signal → low
	}
}

// hostName is a hostname pre-split into a separator-stripped "joined" form (for
// matching multi-word product names like "Apple TV 4K") and a token list (for
// short, ambiguous tokens like "pc" or "mbp").
type hostName struct {
	joined string
	tokens map[string]bool
}

func normalizeHost(raw string) hostName {
	lower := strings.ToLower(raw)
	var b strings.Builder
	tokens := map[string]bool{}
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens[cur.String()] = true
			cur.Reset()
		}
	}
	for _, r := range lower {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return hostName{joined: b.String(), tokens: tokens}
}

func (h hostName) joinedHas(subs ...string) bool {
	for _, sub := range subs {
		if sub != "" && strings.Contains(h.joined, sub) {
			return true
		}
	}
	return false
}

func (h hostName) hasTok(toks ...string) bool {
	for _, t := range toks {
		if h.tokens[t] {
			return true
		}
	}
	return false
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
