// Package coverage assembles GET /api/v1/coverage (2.0 E6): which inference
// rules and identity probes have fired on this network, the health of each
// collector, and what this install cannot see, each with a plain reason the
// interface can show as written.
package coverage

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/health"
	"github.com/breed007/Tessera/internal/reconcile"
)

// Report is the coverage response.
type Report struct {
	GeneratedAt    time.Time          `json:"generated_at"`
	Rules          []Rule             `json:"rules"`
	IdentityProbes []Probe            `json:"identity_probes"`
	ICMPMode       string             `json:"icmp_mode"` // off | not_started | datagram | raw | unavailable
	Collectors     []health.Collector `json:"collectors"`
	CannotSee      []Blind            `json:"cannot_see"`
	// Running names every collector this install runs, health-tracked or
	// not (the packet sensor, Fingerbank), so the sources screen can list
	// each one (2.0 U6).
	Running []string `json:"running"`
}

// Rule is one inference rule's coverage. A rule that has never fired has
// Fired false and no LastFired.
type Rule struct {
	ID        string     `json:"id"`
	Signal    string     `json:"signal"`
	Fired     bool       `json:"fired"`
	Hosts     int        `json:"hosts"`   // hosts whose evidence it matches now
	Decided   int        `json:"decided"` // hosts whose inferred class or OS it helped decide
	LastFired *time.Time `json:"last_fired,omitempty"`
}

// Probe is one identity probe's coverage.
type Probe struct {
	Kind        string     `json:"kind"`
	Label       string     `json:"label"`
	Probe       string     `json:"probe"`
	Fired       bool       `json:"fired"`
	Identifiers int        `json:"identifiers"` // distinct identifiers of this kind in the log
	HostsKeyed  int        `json:"hosts_keyed"` // hosts keyed on one
	LastFired   *time.Time `json:"last_fired,omitempty"`
}

// Blind is one thing this install cannot see.
type Blind struct {
	ID      string `json:"id"`                // stable: unprivileged_container, packet_capture_off, ...
	Subject string `json:"subject,omitempty"` // the collector, scope or exclusion it is about
	Reason  string `json:"reason"`            // a plain sentence for the interface
	Detail  string `json:"detail,omitempty"`  // the underlying error, when there is one
	// Since is when an ongoing problem began, for the entries that have one.
	Since *time.Time `json:"since,omitempty"`
	// Kept is, on an unreadable honeypot list, how many controller
	// exclusions are still in effect. Absent when no count is stated (a
	// viewer), so a zero here always means none.
	Kept *int `json:"kept,omitempty"`
}

// Blind ids.
const (
	BlindUnprivileged    = "unprivileged_container"
	BlindCaptureOff      = "packet_capture_off"
	BlindICMPOff         = "icmp_off"
	BlindICMPUnavailable = "icmp_unavailable"
	BlindScopeSkipped    = "scope_skipped"
	BlindController      = "controller_unreachable"
	BlindSource          = "source_unreadable"
	BlindCollapsed       = "collector_collapsed"
	BlindExcluded        = "excluded_scope"
	BlindHoneypotUnread  = "honeypot_list_unread"
)

// Visibility is what the running install knows about its own reach.
type Visibility struct {
	Unprivileged  bool               // running in an unprivileged container
	CaptureBuilt  bool               // the binary has packet capture
	SensorEnabled bool               // capture is configured with at least one source
	SensorTried   bool               // the sensor has tried to open its sources
	SensorOpen    int                // capture sources open
	ProberEnabled bool               // the active prober is on
	ICMPMode      string             // the prober's ICMP mode
	Skipped       []string           // configured subnets the sweep skips, with why
	Statuses      []collector.Status // pollers' last-cycle health
	Exclusions    []entity.Exclusion // every exclusion; those in effect with no-probe reach are reported
	Running       []string           // names of the collectors this install runs
}

// Build assembles the report.
func Build(now time.Time, firings []entity.Firing, collectors []health.Collector, v Visibility) Report {
	rep := Report{GeneratedAt: now.UTC(), ICMPMode: v.ICMPMode, Collectors: collectors, Running: slices.Sorted(slices.Values(v.Running))}
	if rep.Running == nil {
		rep.Running = []string{}
	}
	if rep.Collectors == nil {
		rep.Collectors = []health.Collector{}
	}
	if rep.ICMPMode == "" {
		rep.ICMPMode = "off"
	}
	byKey := map[string]entity.Firing{}
	for _, f := range firings {
		byKey[f.Kind+"\x00"+f.ID] = f
	}
	for _, r := range reconcile.Rules() {
		f, ok := byKey[reconcile.CoverageRule+"\x00"+r.ID]
		rep.Rules = append(rep.Rules, Rule{ID: r.ID, Signal: r.Signal, Fired: ok && f.LastFired != nil,
			Hosts: f.Hosts, Decided: f.Decided, LastFired: f.LastFired})
	}
	for _, p := range reconcile.IdentityProbes() {
		f, ok := byKey[reconcile.CoverageIdentity+"\x00"+p.Kind]
		rep.IdentityProbes = append(rep.IdentityProbes, Probe{Kind: p.Kind, Label: p.Label, Probe: p.Probe,
			Fired: ok && f.LastFired != nil, Identifiers: f.Hosts, HostsKeyed: f.Decided, LastFired: f.LastFired})
	}
	rep.CannotSee = cannotSee(now, collectors, v)
	return rep
}

func cannotSee(now time.Time, collectors []health.Collector, v Visibility) []Blind {
	out := []Blind{}
	if v.Unprivileged {
		out = append(out, Blind{ID: BlindUnprivileged, Reason: "Tessera is running in an unprivileged container. " +
			"It sees the network through the container's own interface, so it cannot capture other devices' traffic, " +
			"and it learns MAC addresses only for devices on its own network segment."})
	}
	switch {
	case !v.CaptureBuilt:
		out = append(out, Blind{ID: BlindCaptureOff, Reason: "This build has no packet capture. " +
			"DHCP fingerprints and the mDNS, SSDP and NetBIOS names devices announce on their own are not collected."})
	case !v.SensorEnabled:
		out = append(out, Blind{ID: BlindCaptureOff, Reason: "Packet capture is turned off. " +
			"DHCP fingerprints and the mDNS, SSDP and NetBIOS names devices announce on their own are not collected."})
	case v.SensorTried && v.SensorOpen == 0:
		out = append(out, Blind{ID: BlindCaptureOff, Reason: "Packet capture is configured, but no capture interface could be opened. " +
			"The log names the interface and the error."})
	}
	if v.ProberEnabled {
		switch v.ICMPMode {
		case "off":
			out = append(out, Blind{ID: BlindICMPOff, Reason: "ICMP echo is turned off. " +
				"A device that answers no TCP or UDP probe is not found."})
		case "unavailable":
			out = append(out, Blind{ID: BlindICMPUnavailable, Reason: "ICMP echo is unavailable: the system refused an unprivileged ICMP socket, " +
				"and Tessera lacks the CAP_NET_RAW capability for a raw one. A device that answers no TCP or UDP probe is not found."})
		}
		for _, s := range v.Skipped {
			out = append(out, Blind{ID: BlindScopeSkipped, Subject: s, Reason: "This configured scope is not swept: " + s + "."})
		}
	}
	unreachable := map[string]bool{}
	unread := map[string]int{}
	for _, c := range collectors {
		unreachable[c.Name] = c.State == health.StateUnreachable
		unread[c.Name] = c.Unread
	}
	statuses := append([]collector.Status(nil), v.Statuses...)
	sort.Slice(statuses, func(i, j int) bool { return statuses[i].Name < statuses[j].Name })
	for _, st := range statuses {
		if st.State != "error" {
			continue
		}
		when := ""
		if !st.LastRun.IsZero() {
			when = " (last tried " + st.LastRun.UTC().Format(time.RFC3339) + ")"
		}
		// An unreachable collector's devices are held online. A partial
		// read holds only the devices of the parts it could not read. A poll
		// that read its devices but failed elsewhere (a controller's network
		// list) holds nothing.
		effect := " Devices only it reports are not marked offline until it can be read again, for at most the collapse window from when each was last seen."
		switch {
		case unreachable[st.Name]:
		case unread[st.Name] > 0:
			effect = fmt.Sprintf(" Part of it was read. The %d devices the unread part reported before are not marked offline while this lasts, for at most the collapse window.", unread[st.Name])
		default:
			effect = " Its device list was read; the rest of what it reports may be out of date."
		}
		switch {
		case st.Name == "unifi" || strings.HasPrefix(st.Name, "proxmox"):
			out = append(out, Blind{ID: BlindController, Subject: st.Name, Detail: st.Err,
				Reason: fmt.Sprintf("The %s controller could not be read%s.", label(st.Name), when) + effect})
		case st.Name == "dns" || st.Name == "dhcp-leases":
			out = append(out, Blind{ID: BlindSource, Subject: st.Name, Detail: st.Err,
				Reason: fmt.Sprintf("The %s could not be read%s.", label(st.Name), when) + effect})
		}
	}
	for _, st := range statuses {
		if st.Warning != nil && st.Warning.ID == collector.WarnHoneypotUnread {
			out = append(out, HoneypotUnread(st.Name, st.Warning.Since, st.Warning.Detail, ControllerExclusions(now, v.Exclusions)))
		}
	}
	for _, c := range collectors {
		if c.State == health.StateCollapsed {
			out = append(out, Blind{ID: BlindCollapsed, Subject: c.Name,
				Reason: fmt.Sprintf("The %s collector is reporting far fewer devices than usual. ", label(c.Name)) + c.Reason})
		}
	}
	out = append(out, Excluded(now, v.Exclusions)...)
	return out
}

// HoneypotUnread is the entry for a controller whose honeypot list could not
// be read since the given time. kept is how many controller exclusions are
// still in effect. A negative kept states no count: a viewer may not see
// every exclusion, so a count, and above all a zero, could be false for them.
func HoneypotUnread(name string, since time.Time, detail string, kept int) Blind {
	since = since.UTC()
	r := fmt.Sprintf("The %s controller's honeypot list has not been readable since %s. ", label(name), since.Format(time.RFC3339))
	switch {
	case kept < 0:
		r += "Any honeypot exclusions Tessera last read from it stay in place, but a honeypot added on the controller since then is not excluded until the list can be read again."
	case kept > 0:
		r += "Tessera is keeping the " + plural(kept, "honeypot exclusion", "honeypot exclusions") +
			" it last read, so those addresses are still not probed, but a honeypot added on the controller since then is not excluded until the list can be read again."
	default:
		r += "Tessera has no honeypot exclusions from it to keep, so a honeypot set up on the controller is not excluded from probing until the list can be read."
	}
	b := Blind{ID: BlindHoneypotUnread, Subject: name, Reason: r, Detail: detail, Since: &since}
	if kept >= 0 {
		b.Kept = &kept
	}
	return b
}

// ControllerExclusions counts the controller-declared exclusions in effect.
func ControllerExclusions(now time.Time, xs []entity.Exclusion) int {
	n := 0
	for _, x := range xs {
		if x.Origin == entity.OriginController && x.InEffect(now) {
			n++
		}
	}
	return n
}

// Excluded lists each range excluded from probing on its own, with its
// reason, and counts the single-device exclusions in one line. The API calls
// it again with only the exclusions a viewer may see (2.0 U6).
func Excluded(now time.Time, xs []entity.Exclusion) []Blind {
	var out []Blind
	single, honeypots := 0, 0
	for _, x := range xs {
		if !x.InEffect(now) || !x.Reach.NoProbe() {
			continue
		}
		if x.Kind == entity.TargetCIDR {
			r := "This range is excluded from probing"
			if x.Reason != "" {
				r += ": " + strings.TrimSuffix(x.Reason, ".")
			}
			out = append(out, Blind{ID: BlindExcluded, Subject: x.Target, Reason: r + ". Tessera sends it nothing, so it knows only what controllers and passive listening report."})
			continue
		}
		single++
		if x.Origin == entity.OriginController {
			honeypots++
		}
	}
	if single > 0 {
		r := plural(single, "device or address is", "devices or addresses are") + " excluded from probing"
		if honeypots > 0 {
			r += ", " + plural(honeypots, "of them a honeypot", "of them honeypots") + " the controller declared"
		}
		out = append(out, Blind{ID: BlindExcluded, Reason: r + ". Tessera sends them nothing."})
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func label(name string) string {
	switch {
	case name == "unifi":
		return "UniFi"
	case name == "proxmox":
		return "Proxmox VE"
	case strings.HasPrefix(name, "proxmox:"):
		return "Proxmox VE (instance " + strings.TrimPrefix(name, "proxmox:") + ")"
	case name == "dns":
		return "DNS server or hosts file"
	case name == "dhcp-leases":
		return "DHCP lease file"
	case name == "active":
		return "active sweep"
	}
	return name
}

// Unprivileged reports whether this process runs in a user namespace that
// maps its root to an unprivileged user on the host: an unprivileged
// container. False where /proc is absent.
func Unprivileged() bool {
	b, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return false
	}
	return unprivilegedMap(string(b))
}

// unprivilegedMap reads a uid_map: "inside outside count" per line. The
// initial namespace maps 0 to 0; an unprivileged container maps its 0 to a
// nonzero host id.
func unprivilegedMap(m string) bool {
	for _, line := range strings.Split(m, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		if f[0] == "0" && f[1] != "0" {
			return true
		}
	}
	return false
}
