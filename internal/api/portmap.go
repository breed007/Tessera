package api

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/breed007/Tessera/internal/collector/unifi"
	"github.com/breed007/Tessera/internal/entity"
)

// PortSlot is one physical port on a switch: empty, or the device patched into it.
type PortSlot struct {
	Port     int    `json:"port"`
	Device   string `json:"device,omitempty"`
	StableID string `json:"stable_id,omitempty"`
	Speed    string `json:"speed,omitempty"`
	VLAN     *int   `json:"vlan,omitempty"`
}

// SwitchPorts is a switch's faceplate: every port 1..Total, with occupants filled.
type SwitchPorts struct {
	StableID string `json:"stable_id"`
	Name     string `json:"name"`
	Model    string `json:"model,omitempty"`
	IconURL  string `json:"icon_url"`
	Total    int    `json:"total"`
	// PortsFrom says where Total came from: "controller", "device_list", or
	// empty when neither knew and only the ports in use are drawn.
	PortsFrom string     `json:"ports_from,omitempty"`
	Used      int        `json:"used"`
	Ports     []PortSlot `json:"ports"`
}

// maxSwitchPorts bounds a faceplate: no switch has more ports, and a
// reported port number or count above it would build that many slots.
const maxSwitchPorts = 1024

// PortmapView is the patch-panel page: one faceplate per port-bearing device.
type PortmapView struct {
	Switches []SwitchPorts `json:"switches"`
}

// handlePortmap builds a per-switch port map from the topology edges (each child
// records the parent switch MAC + numeric port). The port count comes from the
// controller's port table, or from the opted-in device list, so empty ports
// render too; without either, only the ports in use are drawn.
func (s *Server) handlePortmap(w http.ResponseWriter, r *http.Request) {
	snap, err := s.entities(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	hostByID := map[int64]entity.Host{}
	for _, h := range snap.Hosts {
		hostByID[h.ID] = h
	}
	ifaceOwner := map[string]int64{}
	macsByHost := map[int64][]string{}
	vendorByHost := map[int64]string{}
	for _, i := range snap.Interfaces {
		ifaceOwner[strings.ToLower(i.MAC)] = i.HostID
		macsByHost[i.HostID] = append(macsByHost[i.HostID], i.MAC)
		if vendorByHost[i.HostID] == "" {
			vendorByHost[i.HostID] = i.OUIVendor
		}
	}

	// parentID → port → slot.
	occ := map[int64]map[int]PortSlot{}
	for _, t := range snap.Topology {
		port, err := strconv.Atoi(t.SwitchPort)
		if err != nil || port < 1 || port > maxSwitchPorts {
			continue // non-numeric (e.g. "wifi"), or not a plausible port number
		}
		parent, ok := ifaceOwner[strings.ToLower(t.Switch)]
		if !ok {
			continue
		}
		child := hostByID[t.HostID]
		if occ[parent] == nil {
			occ[parent] = map[int]PortSlot{}
		}
		if _, taken := occ[parent][port]; taken {
			continue
		}
		occ[parent][port] = PortSlot{Port: port, Device: hostLabel(child), StableID: child.StableID, Speed: fmtLinkSpeed(t.Speed), VLAN: t.VLAN}
	}

	out := PortmapView{Switches: []SwitchPorts{}}
	for id, ports := range occ {
		h := hostByID[id]
		total, from, _ := unifi.PortCount(macsByHost[id], h.Model)
		if total > maxSwitchPorts {
			total, from = 0, ""
		}
		// Never drop an occupied port: a count below the highest port in use
		// (a stale count, or none at all) grows to include it.
		for p := range ports {
			if p > total {
				total = p
			}
		}
		_, icon := s.effectiveIcon(h.Icon, vendorByHost[id], h.OSGuess, h.DeviceClass, h.Model)
		sw := SwitchPorts{StableID: h.StableID, Name: hostLabel(h), Model: h.Model, IconURL: icon, Total: total, PortsFrom: from, Used: len(ports)}
		for p := 1; p <= total; p++ {
			if slot, taken := ports[p]; taken {
				sw.Ports = append(sw.Ports, slot)
			} else {
				sw.Ports = append(sw.Ports, PortSlot{Port: p})
			}
		}
		out.Switches = append(out.Switches, sw)
	}
	sort.Slice(out.Switches, func(i, j int) bool { return out.Switches[i].Name < out.Switches[j].Name })
	writeJSON(w, http.StatusOK, out)
}
