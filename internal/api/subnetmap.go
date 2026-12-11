package api

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// The address map behind the mosaic (docs/spec-2.0.md "Interface data needs",
// docs/design-2.0.md §3). A /24 is one bed of 256 tiles. A larger prefix is a
// stack of /24 beds: up to four come back in one response, which covers a /22;
// beyond that the response carries one bed (or the window asked for) plus a
// per-bed summary, so the interface can show the whole prefix at a glance and
// open one bed at a time. Prefixes wider than /16 are refused: 256 beds is
// already more than anyone reads as a map. IPv6 is not part of 2.0.

const (
	mapMaxBits      = 16 // widest prefix mapped
	mapWindowMax    = 4  // beds per response (a /22)
	mapFlagNoProbe  = "no-probe"
	mapFlagNoAlert  = "no-alert"
	mapFlagHidden   = "hidden"
	mapFlagConflict = "conflict"          // any open disagreement about the device
	mapFlagIdentity = "identity-conflict" // the chip: sources disagree about what it is
	mapFlagNew      = "new"
	mapFlagDecoy    = "decoy"

	// mapNewWithin is how recently a device must have first appeared to be
	// marked new. "Not yet marked expected" alone marks nearly every device
	// on an install whose operator never reviews, and a mark on every tile
	// says nothing (design §3: a white rim means new).
	mapNewWithin = 7 * 24 * time.Hour
)

// MapEntry is one address. Free addresses carry only ip, state and, if an
// exclusion covers them, the no-probe flag. An address held by a device the
// caller is not shown (a hidden exclusion, without include_hidden) keeps its
// state, so it is never offered as free, and carries nothing about the device.
type MapEntry struct {
	IP          string     `json:"ip"`
	State       string     `json:"state"` // active | stale | reserved | free | network | broadcast
	Family      string     `json:"family,omitempty"`
	Flags       []string   `json:"flags,omitempty"`
	StableID    string     `json:"stable_id,omitempty"`
	Name        string     `json:"name,omitempty"`
	DeviceClass string     `json:"device_class,omitempty"`
	Model       string     `json:"model,omitempty"`
	Vendor      string     `json:"vendor,omitempty"`
	MAC         string     `json:"mac,omitempty"`
	LastSeen    *time.Time `json:"last_seen,omitempty"`
}

// MapCounts summarizes the whole prefix, not just the beds in the response.
type MapCounts struct {
	Usable    int `json:"usable"` // addresses a device can hold (network and broadcast excluded)
	InUse     int `json:"in_use"` // active + stale + reserved
	Active    int `json:"active"`
	Stale     int `json:"stale"`
	Reserved  int `json:"reserved"`
	Free      int `json:"free"`
	KeptOut   int `json:"kept_out"`           // in use and kept out of probing
	Conflicts int `json:"conflicts"`          // in use with any open disagreement
	Identity  int `json:"identity_conflicts"` // in use with a disagreement about what the device is
	New       int `json:"new"`
}

// MapBed is one /24 of a larger prefix, for the summary.
type MapBed struct {
	Index int    `json:"index"`
	CIDR  string `json:"cidr"`
	InUse int    `json:"in_use"`
}

// SubnetMap is the response of GET /api/v1/subnet/{cidr}/map.
type SubnetMap struct {
	CIDR     string        `json:"cidr"` // the network answered for, canonical
	Subnet   entity.Subnet `json:"subnet"`
	Counts   MapCounts     `json:"counts"`
	Beds     int           `json:"beds"`      // /24 beds in the prefix (1 for a /24 or narrower)
	BedFirst int           `json:"bed_first"` // first bed in entries
	BedCount int           `json:"bed_count"` // beds in entries
	Summary  []MapBed      `json:"bed_summary,omitempty"`
	Entries  []MapEntry    `json:"entries"`
}

// mapPrefix reads the prefix from the path. It is accepted with the slash
// escaped (/subnet/192.0.2.0%2F24/map) or literal (/subnet/192.0.2.0/24/map).
func mapPrefix(r *http.Request) (netip.Prefix, error) {
	raw := r.PathValue("cidr")
	if raw == "" {
		raw = r.PathValue("addr") + "/" + r.PathValue("bits")
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return p, err
	}
	return p.Masked(), nil
}

func (s *Server) handleSubnetMap(w http.ResponseWriter, r *http.Request) {
	prefix, err := mapPrefix(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "a CIDR such as 192.0.2.0/24 is required")
		return
	}
	if !prefix.Addr().Is4() {
		writeErr(w, http.StatusBadRequest, "only IPv4 networks are mapped")
		return
	}
	if prefix.Bits() < mapMaxBits {
		writeErr(w, http.StatusBadRequest, "networks wider than /16 are not mapped")
		return
	}

	// A viewer is told nothing about hidden devices (2.0 B1): their
	// addresses are not in the layer the map is built from, so they read as
	// free, like any address nothing holds.
	all, err := s.entitiesFor(r)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	viewer := !canSeeHidden(r)
	var sn *entity.Subnet
	for i := range all.Subnets {
		if p, err := netip.ParsePrefix(all.Subnets[i].CIDR); err == nil && p.Masked() == prefix {
			sn = &all.Subnets[i]
			break
		}
	}
	if sn == nil {
		writeErr(w, http.StatusNotFound, "no such network")
		return
	}

	// What this caller is shown. Hidden devices are left out exactly as the
	// other reads leave them out: their addresses stay in use (showing them
	// free would offer them for reuse) and lose everything that names the
	// device, including the conflicts about it.
	vis := all
	showHidden := includeHidden(r)
	if !showHidden {
		vis = s.exclusions.Hide(all)
	}
	hosts := map[int64]*entity.Host{}
	for i := range vis.Hosts {
		hosts[vis.Hosts[i].ID] = &vis.Hosts[i]
	}
	vendor := map[int64]string{}
	for _, i := range vis.Interfaces {
		if vendor[i.HostID] == "" && i.OUIVendor != "" {
			vendor[i.HostID] = i.OUIVendor
		}
	}
	visible := map[string]entity.Address{}
	for _, a := range vis.Addresses {
		visible[a.IP] = a
	}
	conflicted, identity := map[string]bool{}, map[string]bool{}
	for _, c := range s.openConflicts(r.Context(), vis) {
		conflicted[c.Subject] = true
		if identityConflict(c) {
			identity[c.Subject] = true
		}
	}

	// Every address the entity layer has inside the prefix, keyed by IP.
	observed := map[netip.Addr]entity.Address{}
	for _, a := range all.Addresses {
		ip, err := netip.ParseAddr(a.IP)
		if err != nil {
			continue
		}
		if ip = ip.Unmap(); prefix.Contains(ip) {
			observed[ip] = a
		}
	}

	now := time.Now()
	size := 1 << (32 - prefix.Bits())
	first := prefix.Addr()
	last := addrAdd(first, size-1)
	edges := prefix.Bits() <= 30 // /31 and /32 have no network or broadcast address

	entry := func(ip netip.Addr) MapEntry {
		e := MapEntry{IP: ip.String(), State: string(entity.StateFree)}
		if edges && ip == first {
			e.State = "network"
			return e
		}
		if edges && ip == last {
			e.State = "broadcast"
			return e
		}
		ex, noProbe := s.exclusions.ProbeExclusion(ip)
		if noProbe && viewer && ex.Reach.Hidden() {
			noProbe = false // the mark would say a hidden exclusion is there
		}
		a, seen := observed[ip]
		if !seen || a.State == entity.StateFree {
			if noProbe {
				e.Flags = []string{mapFlagNoProbe}
			}
			return e
		}
		e.State = string(a.State)
		va, shown := visible[a.IP]
		if !shown {
			e.Flags = []string{mapFlagHidden, mapFlagNoProbe, mapFlagNoAlert}
			return e
		}
		e.MAC = va.MAC
		if !va.LastSeen.IsZero() {
			t := va.LastSeen
			e.LastSeen = &t
		}
		e.Family = string(deviceclass.FamilyUnknown)
		var h *entity.Host
		if va.HostID != nil {
			h = hosts[*va.HostID]
		}
		if h != nil {
			e.StableID, e.Name, e.DeviceClass, e.Model = h.StableID, h.DisplayName, h.DeviceClass, h.Model
			e.Vendor = vendor[h.ID]
			e.Family = string(deviceclass.FamilyOf(h.DeviceClass))
			if h.Exclusion != nil && h.Exclusion.Reach.NoProbe() {
				noProbe = true
			}
		}
		if noProbe {
			e.Flags = append(e.Flags, mapFlagNoProbe)
		}
		if h != nil && h.Ignored {
			e.Flags = append(e.Flags, mapFlagNoAlert)
		}
		if showHidden && h != nil && h.Exclusion != nil && h.Exclusion.Reach.Hidden() {
			e.Flags = append(e.Flags, mapFlagHidden)
		}
		about := func(m map[string]bool) bool {
			return m[a.IP] || (va.MAC != "" && m[va.MAC]) || (h != nil && m[h.StableID])
		}
		if about(conflicted) {
			e.Flags = append(e.Flags, mapFlagConflict)
		}
		if about(identity) {
			e.Flags = append(e.Flags, mapFlagIdentity)
		}
		// A decoy is never "new": it is not a device anyone reviews.
		if e.Family == string(deviceclass.FamilyDecoy) {
			e.Flags = append(e.Flags, mapFlagDecoy)
		} else if h != nil && !h.IsExpected && !h.Ignored && now.Sub(h.FirstSeen) < mapNewWithin {
			e.Flags = append(e.Flags, mapFlagNew)
		}
		return e
	}

	// The network as Tessera holds it, canonical: a request for
	// 192.0.2.5/24 is answered for 192.0.2.0/24, and says so.
	out := SubnetMap{CIDR: prefix.String(), Subnet: *sn, Beds: 1}
	out.Subnet.CIDR = prefix.String()
	if prefix.Bits() < 24 {
		out.Beds = 1 << (24 - prefix.Bits())
	}

	// Counts over the whole prefix come from the observed addresses alone, so
	// a /16 costs what it holds, not what it spans.
	out.Counts.Usable = size
	if edges {
		out.Counts.Usable -= 2
	}
	perBed := make([]int, out.Beds)
	for ip := range observed {
		if edges && (ip == first || ip == last) {
			continue
		}
		e := entry(ip)
		switch entity.AddressState(e.State) {
		case entity.StateActive:
			out.Counts.Active++
		case entity.StateStale:
			out.Counts.Stale++
		case entity.StateReserved:
			out.Counts.Reserved++
		default:
			continue
		}
		out.Counts.InUse++
		if out.Beds > 1 {
			perBed[addrOffset(first, ip)/256]++
		}
		for _, f := range e.Flags {
			switch f {
			case mapFlagNoProbe:
				out.Counts.KeptOut++
			case mapFlagConflict:
				out.Counts.Conflicts++
			case mapFlagIdentity:
				out.Counts.Identity++
			case mapFlagNew:
				out.Counts.New++
			}
		}
	}
	out.Counts.Free = out.Counts.Usable - out.Counts.InUse

	// The window: every bed when the prefix fits (a /22 or narrower), else one
	// bed unless ?beds asks for up to four.
	out.BedCount = min(out.Beds, mapWindowMax)
	if out.Beds > mapWindowMax {
		out.BedCount = 1
	}
	if v := r.URL.Query().Get("beds"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > mapWindowMax {
			writeErr(w, http.StatusBadRequest, "beds must be 1 to 4")
			return
		}
		out.BedCount = min(n, out.Beds)
	}
	if v := r.URL.Query().Get("bed"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n >= out.Beds {
			writeErr(w, http.StatusBadRequest, "bed is out of range for this network")
			return
		}
		out.BedFirst = n
	}
	out.BedCount = min(out.BedCount, out.Beds-out.BedFirst)

	if out.Beds > 1 {
		out.Summary = make([]MapBed, out.Beds)
		for i := range out.Summary {
			out.Summary[i] = MapBed{Index: i, CIDR: netip.PrefixFrom(addrAdd(first, i*256), 24).String(), InUse: perBed[i]}
		}
	}

	start, n := 0, size
	if out.Beds > 1 {
		start, n = out.BedFirst*256, out.BedCount*256
	}
	out.Entries = make([]MapEntry, 0, n)
	ip := addrAdd(first, start)
	for i := 0; i < n; i++ {
		out.Entries = append(out.Entries, entry(ip))
		ip = ip.Next()
	}
	writeJSON(w, http.StatusOK, out)
}

// addrAdd returns a + n for an IPv4 address.
func addrAdd(a netip.Addr, n int) netip.Addr {
	b := a.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v += uint32(n)
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// addrOffset returns ip - base for IPv4 addresses.
func addrOffset(base, ip netip.Addr) int {
	a, b := base.As4(), ip.As4()
	av := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	bv := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	return int(bv - av)
}

// osChipFloor is the confidence both sides of an operating-system
// disagreement must carry for it to chip a tile. Below it a side is a guess:
// an OS read from a service type (50), a UPnP server string (45), or a
// verdict resting on an open port alone, which is capped at
// observation.PortOnlyCap (65). The floor sits just above that cap, so no
// port-only guess ever chips, and a new guess-based source is covered by its
// confidence rather than by being added to a list (2.0 B1). A disagreement
// below the floor is worth reading on the device page, not worth a mark on
// the floor.
const osChipFloor = observation.PortOnlyCap + 1

// identityConflict reports whether a disagreement is about what the device is,
// which is what the chipped corner marks (design §3). Class, model and vendor
// always are. The operating system is when both sides are confident
// (osChipFloor). Names and everything else stay visible in the host page, the
// conflicts list and the list view's filter, but do not chip the tile: on a
// real network they would chip nearly every one.
func identityConflict(c entity.Conflict) bool {
	switch observation.Attribute(c.Attribute) {
	case observation.AttrDeviceClass, observation.AttrModel, observation.AttrOUIVendor:
		return true
	case observation.AttrOSGuess:
		return c.ConfA >= osChipFloor && c.ConfB >= osChipFloor
	}
	return false
}
