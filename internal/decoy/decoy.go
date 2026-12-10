// Package decoy spots probable decoys (honeypots) that no controller reports,
// so Tessera can propose leaving them alone (2.0 E3, the secondary path).
//
// WHERE THE RULE COMES FROM. One capture of a gateway honeypot, taken by
// Tessera's own prober on the QA network and kept as the fixture
// internal/reconcile/testdata/fixtures/decoy-gateway-honeypot.json. With the
// default port list it showed:
//
//   - TCP 22, 80 and 445 accepted the connection at once and then sent
//     nothing: no SSH identification string within the banner window, zero
//     bytes in answer to an HTTP HEAD, no answer to an SMB negotiate.
//   - Every other port, and the closed-port timing probe, was silently
//     dropped: no RST, no answer.
//
// THE RULE. A host is suspected when, at the latest sighting of each port and
// within the last week:
//
//   - port 22 accepted and sent zero bytes (an SSH server sends its
//     identification string first, RFC 4253 §4.2), and
//   - an HTTP port accepted Tessera's HEAD and sent zero bytes back (any HTTP
//     server answers a request, with or without a Server header), and
//   - at least three TCP ports are open, and none has ever produced a banner.
//
// Silence must be PROVEN: the prober records a silent_service observation
// only when its banner grab ran and got nothing, on 22 and the HTTP ports. A
// missing banner is not silence (banners can be turned off), so with banners
// off nothing is recorded and nothing is suspected. Needing both 22 and HTTP
// rules out an SSH tarpit or a slow sshd beside client-first services (TLS,
// SMB, RDP), which stay silent on any healthy host and are never counted.
//
// WHERE IT WORKS. Off the local segment, in practice. A host with a vendor
// (non-randomized) MAC is skipped, because a vendor fingerprint is an identity
// someone else established; on the local segment almost every host has one.
// The routed networks Tessera reaches from an LXC or VM are where an unknown
// address with no MAC is the norm, and where this rule applies.
//
// WHAT IT NEVER DOES. It never applies anything by itself: a suspicion becomes
// a suggested exclusion that an operator approves, unless the operator has
// set auto_exclude_suspected_decoys. And it never second-guesses an identity
// someone else established: a host the controller, a vendor fingerprint or an
// operator has described is left alone.
package decoy

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// sshPort is the port whose silence is the core tell.
const sshPort = 22

// HTTPPorts are the ports the prober sends a HEAD on. It must match httpPorts
// in collector/active; TestDecoyHTTPPortsMatchTheProber checks.
var HTTPPorts = map[int]bool{80: true, 8080: true, 8000: true, 8008: true, 81: true}

// minOpenPorts is how many TCP ports must be open, none with a banner. The
// capture had three.
const minOpenPorts = 3

// EvidenceMaxAge is how old proven silence may be. Older evidence no longer
// describes the host: an auto-applied exclusion stops the probing that would
// refresh it, so after the exclusion expires the host is suspected again only
// once a new sweep proves it silent again.
const EvidenceMaxAge = 7 * 24 * time.Hour

// latestSlack absorbs the moments between a port's open_port and its
// silent_service observation within one probe.
const latestSlack = time.Minute

// Suspicion is one host that looks like a decoy.
type Suspicion struct {
	HostID   int64
	StableID string
	Target   string // the address to exclude
	Reason   string // shown with the suggestion
}

// Suspects returns the hosts in snap that look like decoys. silent holds the
// prober's silent_service observations (newest first or in any order). Call
// it on a snapshot with exclusions applied (Registry.Apply), so hosts already
// excluded are skipped.
func Suspects(snap entity.Snapshot, silent []observation.Observation, now time.Time) []Suspicion {
	// Newest proven silence per address and port.
	type ipPort struct {
		ip   netip.Addr
		port int
	}
	quiet := map[ipPort]time.Time{}
	for _, o := range silent {
		if o.Attribute != observation.AttrSilentService || o.Source != observation.SourceActiveTCP {
			continue
		}
		ip, err := netip.ParseAddr(o.Subject)
		if err != nil {
			continue
		}
		var port int
		if _, err := fmt.Sscanf(o.Value, "tcp/%d", &port); err != nil {
			continue
		}
		k := ipPort{ip.Unmap(), port}
		if o.ObservedAt.After(quiet[k]) {
			quiet[k] = o.ObservedAt
		}
	}

	vendors := map[int64]bool{}
	for _, i := range snap.Interfaces {
		if i.OUIVendor != "" && !i.IsRandomized {
			vendors[i.HostID] = true
		}
	}
	addrs := map[int64][]netip.Addr{}
	for _, a := range snap.Addresses {
		if a.HostID == nil || a.State == entity.StateFree {
			continue
		}
		if ip, err := netip.ParseAddr(a.IP); err == nil {
			addrs[*a.HostID] = append(addrs[*a.HostID], ip.Unmap())
		}
	}
	type ports struct {
		open    []int
		seen    map[int]time.Time
		banners int
	}
	svc := map[int64]*ports{}
	for _, s := range snap.Services {
		if s.HostID == nil || s.Proto != "tcp" || s.Source != string(observation.SourceActiveTCP) {
			continue
		}
		p := svc[*s.HostID]
		if p == nil {
			p = &ports{seen: map[int]time.Time{}}
			svc[*s.HostID] = p
		}
		if !slices.Contains(p.open, s.Port) {
			p.open = append(p.open, s.Port)
		}
		if s.LastSeen.After(p.seen[s.Port]) {
			p.seen[s.Port] = s.LastSeen
		}
		if s.Banner != "" {
			p.banners++
		}
	}

	var out []Suspicion
	for _, h := range snap.Hosts {
		p := svc[h.ID]
		if p == nil || p.banners > 0 || len(p.open) < minOpenPorts {
			continue
		}
		if h.Exclusion != nil || describedByOthers(h) || vendors[h.ID] {
			continue
		}
		as := addrs[h.ID]
		if len(as) != 1 {
			// No address to exclude, or several: a decoy answers at one
			// address, and guessing which of several to exclude is not a
			// suggestion worth making.
			continue
		}
		// provenSilent: the port's latest sighting was a silent one, recently.
		provenSilent := func(port int) bool {
			at, ok := quiet[ipPort{as[0], port}]
			last, open := p.seen[port]
			return ok && open && !at.Before(last.Add(-latestSlack)) && now.Sub(at) <= EvidenceMaxAge
		}
		if !provenSilent(sshPort) {
			continue
		}
		var silentHTTP []int
		for _, port := range p.open {
			if HTTPPorts[port] && provenSilent(port) {
				silentHTTP = append(silentHTTP, port)
			}
		}
		if len(silentHTTP) == 0 {
			continue
		}
		slices.Sort(p.open)
		out = append(out, Suspicion{
			HostID: h.ID, StableID: h.StableID, Target: as[0].String(),
			Reason: fmt.Sprintf("Possible decoy: TCP %s accept connections and none has ever answered; SSH, which always speaks first, and HTTP, which answers every request, sent nothing", portList(p.open)),
		})
	}
	return out
}

// describedByOthers reports whether anyone other than Tessera's own
// inference has said what the host is. The heuristic never overrides that.
func describedByOthers(h entity.Host) bool {
	if h.IsExpected || h.Notes != "" || len(h.Tags) > 0 || h.Model != "" {
		return true
	}
	return by(h.DeviceClassBy) || by(h.OSGuessBy)
}

func by(source string) bool {
	return source != "" && source != string(observation.SourceInferred)
}

func portList(ps []int) string {
	s := ""
	for i, p := range ps {
		switch {
		case i == 0:
		case i == len(ps)-1:
			s += " and "
		default:
			s += ", "
		}
		s += fmt.Sprint(p)
	}
	return s
}
