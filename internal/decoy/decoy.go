// Package decoy spots probable decoys (honeypots) that no controller reports,
// so Tessera can propose leaving them alone (2.0 E3, the secondary path).
//
// WHERE THE RULE COMES FROM. One capture of a gateway honeypot, taken by
// Tessera's own prober on the QA network and kept as the fixture
// internal/reconcile/testdata/fixtures/decoy-gateway-honeypot.json. With the
// default port list it showed:
//
//   - TCP 22, 80 and 445 accepted the connection at once and then sent
//     nothing: no SSH identification string within the banner window, no
//     answer to an HTTP HEAD, no answer to an SMB negotiate.
//   - Every other port, and the closed-port timing probe, was silently
//     dropped: no RST, no answer.
//
// The tell is the first point. RFC 4253 §4.2 has an SSH server send its
// identification string as soon as the connection is up, before the client
// says anything, so a port 22 that accepts and stays silent is not behaving
// like an SSH server. On its own that could be a slow host; together with
// more open ports that are all just as silent, it is the shape of something
// that accepts connections to log them.
//
// WHAT IT DOES NOT USE. A silent HTTP port is not evidence: Tessera records an
// HTTP banner only from the Server header, so an ordinary web server that
// omits the header looks the same as one that never answered. SMB and RDP
// never send an unprompted banner. Neither is counted.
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

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// sshPort is the port whose silence is the tell.
const sshPort = 22

// minSilentPorts is how many open TCP ports, port 22 included, must all be
// silent. The capture had three; requiring three keeps a single slow SSH
// daemon with one other service from ever qualifying.
const minSilentPorts = 3

// Suspicion is one host that looks like a decoy.
type Suspicion struct {
	HostID   int64
	StableID string
	Target   string // the address to exclude
	Reason   string // shown with the suggestion
}

// Suspects returns the hosts in snap that look like decoys. Call it on a
// snapshot with exclusions applied (Registry.Apply), so hosts already
// excluded are skipped.
func Suspects(snap entity.Snapshot) []Suspicion {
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
		banners int
	}
	svc := map[int64]*ports{}
	for _, s := range snap.Services {
		if s.HostID == nil || s.Proto != "tcp" || s.Source != string(observation.SourceActiveTCP) {
			continue
		}
		p := svc[*s.HostID]
		if p == nil {
			p = &ports{}
			svc[*s.HostID] = p
		}
		if !slices.Contains(p.open, s.Port) {
			p.open = append(p.open, s.Port)
		}
		if s.Banner != "" {
			p.banners++
		}
	}

	var out []Suspicion
	for _, h := range snap.Hosts {
		p := svc[h.ID]
		if p == nil || p.banners > 0 || len(p.open) < minSilentPorts || !slices.Contains(p.open, sshPort) {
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
		slices.Sort(p.open)
		out = append(out, Suspicion{
			HostID: h.ID, StableID: h.StableID, Target: as[0].String(),
			Reason: fmt.Sprintf("Possible decoy: TCP %s accept connections but none ever answered, including SSH, which always speaks first", portList(p.open)),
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
