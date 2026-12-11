package api

import (
	"net"
	"net/http"
	"net/netip"
	"sort"

	"github.com/breed007/Tessera/internal/settings"
)

// localNet is one IPv4 network the server has an address on.
type localNet struct {
	CIDR      string `json:"cidr"`
	Interface string `json:"interface"`
	Addresses int    `json:"addresses"`
}

// interfaceAddrs lists the server's interfaces and their addresses; a seam
// so a test can stand in for the host's own.
var interfaceAddrs = func() (map[string][]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := map[string][]netip.Prefix{}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if p, err := netip.ParsePrefix(n.String()); err == nil {
					out[ifc.Name] = append(out[ifc.Name], p)
				}
			}
		}
	}
	return out, nil
}

// suggestNetworks turns interface addresses into ranges an operator might
// sweep: IPv4 only, no loopback or link-local, nothing wider than the sweep
// allows and nothing narrower than a /30. Sorted by interface, then range.
func suggestNetworks(byIf map[string][]netip.Prefix) []localNet {
	out := []localNet{}
	seen := map[string]bool{}
	names := make([]string, 0, len(byIf))
	for name := range byIf {
		names = append(names, name)
	}
	sort.Strings(names) // a network on two interfaces is offered once, on the first
	for _, name := range names {
		for _, p := range byIf[name] {
			a := p.Addr().Unmap()
			if !a.Is4() || a.IsLoopback() || a.IsLinkLocalUnicast() || p.Bits() > 30 || p.Bits() < settings.WidestScanBits {
				continue
			}
			m := netip.PrefixFrom(a, p.Bits()).Masked()
			if seen[m.String()] {
				continue
			}
			seen[m.String()] = true
			out = append(out, localNet{CIDR: m.String(), Interface: name, Addresses: (1 << (32 - m.Bits())) - 2})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Interface != out[j].Interface {
			return out[i].Interface < out[j].Interface
		}
		return out[i].CIDR < out[j].CIDR
	})
	return out
}

// handleSetupNetworks suggests ranges to scan from the server's own network
// interfaces, for the guided start after first-run setup and for Settings >
// Scanning (2.0 U7). It reads the host's addresses and sends nothing.
// Admin-only: the answer describes the host's networks.
func (s *Server) handleSetupNetworks(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	byIf, err := interfaceAddrs()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not read the server's network interfaces")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"networks": suggestNetworks(byIf)})
}
