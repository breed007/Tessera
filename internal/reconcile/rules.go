package reconcile

import (
	"sort"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// Rule coverage (2.0 E6): which inference rules and identity probes have fired
// on this network: the hosts each matches now, and when it last fired.
//
// The counts are derived, not counted. Every rebuild replays the whole log, so
// the number of hosts a rule fires on now is a property of the log, and it is
// the same after a restart, after compaction (which keeps the first and latest
// row of every distinct fact) and in a `tessera diff` replay. A live counter
// incremented per rebuild would grow every 30 seconds and mean nothing. What
// the log cannot keep is the past: a rule that fired on a host since forgotten
// or pruned. The time each rule last fired is therefore persisted, and only
// ever moves forward (see store RecordCoverage).

// Coverage kinds.
const (
	CoverageRule     = "rule"     // an inference rule (inference.go)
	CoverageIdentity = "identity" // a device identifier probe (identity.go, 2.0 E4)
)

// RuleInfo names one inference rule and the signal it reads.
type RuleInfo struct {
	ID     string `json:"id"`
	Signal string `json:"signal"` // port, os, vendor, hostname, apple, dhcp, banner, tcp
}

// ruleCatalog lists every rule inferIdentity can cast a vote for. The open-port
// rules come from their table; the rest are written out, and
// TestRuleCatalogMatchesInference checks this list against every rule id in
// inference.go, so a rule cannot be added without appearing in coverage.
var ruleCatalog = func() []string {
	ids := make([]string, 0, len(portRules)+len(osRules)+48)
	for _, r := range portRules {
		ids = append(ids, r.name)
	}
	for _, r := range osRules {
		ids = append(ids, r.name)
	}
	ids = append(ids,
		"vendor:ubiquiti", "vendor:raspberry-pi", "vendor:iot-chipset", "vendor:camera-maker",
		"vendor:sonos", "vendor:nas-maker", "vendor:tv-maker", "vendor:amazon", "vendor:google",
		"vendor:printer-maker", "vendor:lighting", "vendor:pc-maker",
		"hostname:apple-mobile", "hostname:android", "hostname:windows", "hostname:printer",
		"hostname:camera", "hostname:media", "hostname:nas", "hostname:raspberry-pi", "hostname:esp-iot",
		"apple:tv", "apple:homepod", "apple:mobile", "apple:mac", "apple:unknown-model",
		"dhcp:android", "dhcp:msft", "dhcp:dhcpcd", "dhcp:udhcp-busybox", "dhcp:espressif",
		"dhcp:ring", "dhcp:roku", "dhcp:amazon", "dhcp:google", "dhcp:philips-hue", "dhcp:sonos",
		"dhcp:ubiquiti", "dhcp:hp-printer",
		"banner:linux-distro", "banner:microsoft", "banner:openwrt", "banner:routeros", "banner:darwin",
		"tcp:rst-nudge",
	)
	return ids
}()

// Rules returns every inference rule, in table order.
func Rules() []RuleInfo {
	out := make([]RuleInfo, 0, len(ruleCatalog))
	for _, id := range ruleCatalog {
		sig, _, _ := strings.Cut(id, ":")
		out = append(out, RuleInfo{ID: id, Signal: sig})
	}
	return out
}

// IdentityProbe names one device identifier probe (ARCHITECTURE.md §3.5).
type IdentityProbe struct {
	Kind  string `json:"kind"`  // the identity key prefix: udn, hap, sshfp, tlsfp
	Label string `json:"label"` // what the identifier is
	Probe string `json:"probe"` // what reads it
}

// IdentityProbes returns the identifier probes, strongest first.
func IdentityProbes() []IdentityProbe {
	return []IdentityProbe{
		{observation.IDKindUDN, observation.DeviceIDLabel(observation.IDKindUDN + ":"), "unicast SSDP search"},
		{observation.IDKindHAP, observation.DeviceIDLabel(observation.IDKindHAP + ":"), "HomeKit TXT record over mDNS"},
		{observation.IDKindSSH, observation.DeviceIDLabel(observation.IDKindSSH + ":"), "SSH key exchange on port 22"},
		{observation.IDKindTLS, observation.DeviceIDLabel(observation.IDKindTLS + ":"), "TLS handshake on an open TLS port"},
	}
}

// coverageAcc accumulates one rebuild's firings.
type coverageAcc struct {
	rules map[string]*entity.Firing
	ids   map[string]*idFiring
}

type idFiring struct {
	values map[string]bool
	last   time.Time
}

func newCoverageAcc() *coverageAcc {
	return &coverageAcc{rules: map[string]*entity.Firing{}, ids: map[string]*idFiring{}}
}

// rule records that a rule fired on one host, last seen at seen. decided is
// true when the rule is among those that set the host's class or OS.
func (c *coverageAcc) rule(id string, decided bool, seen time.Time) {
	f := c.rules[id]
	if f == nil {
		f = &entity.Firing{Kind: CoverageRule, ID: id}
		c.rules[id] = f
	}
	f.Hosts++
	if decided {
		f.Decided++
	}
	if f.LastFired == nil || seen.After(*f.LastFired) {
		t := seen
		f.LastFired = &t
	}
}

// identifier records one device identifier sighting.
func (c *coverageAcc) identifier(id string, at time.Time) {
	kind, _, _ := strings.Cut(id, ":")
	f := c.ids[kind]
	if f == nil {
		f = &idFiring{values: map[string]bool{}}
		c.ids[kind] = f
	}
	f.values[id] = true
	if at.After(f.last) {
		f.last = at
	}
}

// firings returns the rebuild's coverage, sorted by kind then id. keyed counts,
// per identifier kind, the hosts whose identity key is of that kind.
func (c *coverageAcc) firings(keyed map[string]int) []entity.Firing {
	out := make([]entity.Firing, 0, len(c.rules)+len(c.ids))
	for _, f := range c.rules {
		out = append(out, *f)
	}
	for kind, f := range c.ids {
		last := f.last
		out = append(out, entity.Firing{
			Kind: CoverageIdentity, ID: kind,
			Hosts: len(f.values), Decided: keyed[kind], LastFired: &last,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// recordHost notes which rules fired on host and which decided it.
// A decoy is skipped, as inference skips it: its ports are bait.
func (c *coverageAcc) recordHost(host entity.Host, fired []string) {
	if host.DeviceClass == deviceclass.Decoy {
		return
	}
	decided := map[string]bool{}
	for _, r := range host.DeviceClassRules {
		decided[r] = true
	}
	for _, r := range host.OSGuessRules {
		decided[r] = true
	}
	for _, r := range fired {
		c.rule(r, decided[r], host.LastSeen)
	}
}
