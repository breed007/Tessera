package exclusion

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/breed007/Tessera/internal/entity"
)

// rank orders reaches so the widest one wins when several exclusions cover a
// host.
func rank(r entity.Reach) int {
	switch r {
	case entity.ReachHidden:
		return 3
	case entity.ReachNoAlert:
		return 2
	case entity.ReachNoProbe:
		return 1
	}
	return 0
}

// Apply marks every host in snap that an exclusion in effect covers: it sets
// Host.Exclusion, and Host.Ignored when the reach keeps the host out of alerts
// and review. Ignored is computed here and nowhere else, so deleting the
// exclusion is all it takes to bring a device back.
//
// A host is covered when any of its interfaces matches a MAC target, or any of
// its current addresses falls under an IP, CIDR or FQDN target.
func (r *Registry) Apply(snap *entity.Snapshot) {
	if r == nil || snap == nil {
		return
	}
	now := r.now()
	var rules, suspicions []*rule
	for _, ru := range r.view.Load().rules {
		if ru.ex.InEffect(now) {
			rules = append(rules, ru)
		}
		if ru.ex.CreatedBy == entity.DecoyActor && !ru.ex.Expired(now) {
			suspicions = append(suspicions, ru)
		}
	}
	macs := map[int64][]string{}
	for _, i := range snap.Interfaces {
		macs[i.HostID] = append(macs[i.HostID], i.MAC)
	}
	ips := map[int64][]netip.Addr{}
	for _, a := range snap.Addresses {
		if a.HostID == nil || a.State == entity.StateFree {
			continue
		}
		if ip, err := netip.ParseAddr(a.IP); err == nil {
			ips[*a.HostID] = append(ips[*a.HostID], ip.Unmap())
		}
	}
	for i := range snap.Hosts {
		h := &snap.Hosts[i]
		h.Exclusion, h.Exclusions, h.Ignored, h.SuspectedDecoy = nil, nil, false, false
		if len(rules) == 0 && len(suspicions) == 0 {
			continue
		}
		hostMACs, hostIPs := macs[h.ID], ips[h.ID]
		// The stable id names the host's identity even when the entity layer
		// has no interface or address row for it yet.
		if v, ok := strings.CutPrefix(h.StableID, "mac:"); ok {
			hostMACs = append(hostMACs, v)
		} else if v, ok := strings.CutPrefix(h.StableID, "ip:"); ok {
			if ip, err := netip.ParseAddr(v); err == nil {
				hostIPs = append(hostIPs, ip.Unmap())
			}
		}
		for _, ru := range suspicions {
			if ru.coversHost(hostMACs, hostIPs) {
				h.SuspectedDecoy = true
			}
		}
		var marks []entity.ExclusionMark
		for _, ru := range rules {
			if ru.coversHost(hostMACs, hostIPs) {
				marks = append(marks, entity.ExclusionMark{
					ID: ru.ex.ID, Target: ru.ex.Target, Reach: ru.ex.Reach,
					Reason: ru.ex.Reason, Origin: ru.ex.Origin,
				})
				continue
			}
			// A MAC exclusion also keeps probes off the addresses its device
			// last held, and the prober refuses them whoever answers there
			// now. A host on one of them is marked so a view can say why it
			// is not probed (2.0 B1). Only the no-probe part reaches it: the
			// host may be another device, which must not vanish or go quiet.
			if ip, ok := ru.lastKnown(hostIPs); ok && ru.ex.Reach.NoProbe() {
				marks = append(marks, entity.ExclusionMark{
					ID: ru.ex.ID, Target: ru.ex.Target, Reach: entity.ReachNoProbe,
					Reason: fmt.Sprintf("Not probed: %s was last held by %s, which exclusion %d keeps out of probing", ip, ru.ex.Target, ru.ex.ID),
					Origin: ru.ex.Origin, Via: entity.ViaLastKnownAddress,
					FromHidden: ru.ex.Reach.Hidden(),
				})
			}
		}
		if len(marks) > 0 {
			// Widest reach first; the oldest exclusion breaks a tie.
			slices.SortStableFunc(marks, func(a, b entity.ExclusionMark) int { return rank(b.Reach) - rank(a.Reach) })
			h.Exclusions = marks
			h.Exclusion = &marks[0]
			h.Ignored = marks[0].Reach.NoAlert()
		}
	}
}

// lastKnown returns the first of ips that a MAC rule covers only through its
// device's last-known addresses.
func (ru *rule) lastKnown(ips []netip.Addr) (netip.Addr, bool) {
	if ru.ex.Kind != entity.TargetMAC {
		return netip.Addr{}, false
	}
	for _, ip := range ips {
		if ru.addrs[ip] {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func (ru *rule) coversHost(macs []string, ips []netip.Addr) bool {
	if ru.ex.Kind == entity.TargetMAC {
		for _, m := range macs {
			if strings.EqualFold(m, ru.mac) {
				return true
			}
		}
		return false
	}
	for _, ip := range ips {
		if ru.matchIP(ip) {
			return true
		}
	}
	return false
}

// Hide returns snap without the hosts a hidden exclusion covers, and without
// everything attached to them: interfaces, addresses, services, topology and
// the conflicts about their subjects. Addresses with no host that fall under a
// hidden target go too. Call it after Apply.
func (r *Registry) Hide(snap entity.Snapshot) entity.Snapshot {
	out, _ := r.hide(snap)
	return out
}

// HiddenSubjects returns every observation subject that belongs to a hidden
// device: its stable id, MACs, addresses and device identifiers, and the
// targets of hidden exclusions whether or not a device is on them yet. Reads that
// are not built from the entity layer (the observation log, events,
// conflict resolutions) filter on it. Call it after Apply.
func (r *Registry) HiddenSubjects(snap entity.Snapshot) map[string]bool {
	_, subjects := r.hide(snap)
	return subjects
}

// HiddenPrefixes returns the ranges of the hidden CIDR exclusions in effect.
// A subject address inside one belongs to a hidden device even before the
// entity layer has it, so a read of the observation log matches recent
// addresses against these.
func (r *Registry) HiddenPrefixes() []netip.Prefix {
	if r == nil {
		return nil
	}
	now := r.now()
	var out []netip.Prefix
	for _, ru := range r.view.Load().rules {
		if ru.ex.Kind == entity.TargetCIDR && ru.prefix.IsValid() && ru.ex.Reach.Hidden() && ru.ex.InEffect(now) {
			out = append(out, ru.prefix)
		}
	}
	return out
}

// HiddenAddressTargets returns the addresses hidden IP exclusions in effect
// name: the addresses hidden in their own right, whoever holds them. A MAC
// or FQDN target's addresses are not among them; they belong to the target
// only while it holds them.
func (r *Registry) HiddenAddressTargets() map[string]bool {
	out := map[string]bool{}
	if r == nil {
		return out
	}
	now := r.now()
	for _, ru := range r.view.Load().rules {
		if ru.ex.Kind == entity.TargetIP && ru.prefix.IsValid() && ru.ex.Reach.Hidden() && ru.ex.InEffect(now) {
			out[ru.prefix.Addr().String()] = true
		}
	}
	return out
}

// HiddenNameTargets returns the host names hidden FQDN exclusions in effect
// name, in ParseTarget's form (lower case, no trailing dot). A device the
// log has seen with one of these names is hidden before the entity layer is
// rebuilt with it (2.1.1).
func (r *Registry) HiddenNameTargets() map[string]bool {
	out := map[string]bool{}
	if r == nil {
		return out
	}
	now := r.now()
	for _, ru := range r.view.Load().rules {
		if ru.ex.Kind == entity.TargetFQDN && ru.ex.Reach.Hidden() && ru.ex.InEffect(now) {
			out[ru.ex.Target] = true
		}
	}
	return out
}

// NormalizeName puts a host name as a collector recorded it into the form
// ParseTarget gives an FQDN target: trimmed, lower case, no trailing dot.
func NormalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// ControllerAddresses returns the addresses a controller has declared (its
// honeypots) with the exclusion in effect. Whatever answers ARP for one, the
// gateway that hosts it, does not own it, so the read API does not hide that
// MAC with the address (as reconcile's ownership guard does not give it the
// address).
func (r *Registry) ControllerAddresses() map[string]bool {
	out := map[string]bool{}
	if r == nil {
		return out
	}
	now := r.now()
	for _, ru := range r.view.Load().rules {
		if ru.ex.Origin == entity.OriginController && ru.ex.Kind == entity.TargetIP && ru.prefix.IsValid() && ru.ex.InEffect(now) {
			out[ru.prefix.Addr().String()] = true
		}
	}
	return out
}

func (r *Registry) hide(snap entity.Snapshot) (entity.Snapshot, map[string]bool) {
	subjects := map[string]bool{}
	if r == nil {
		return snap, subjects
	}
	hidden := map[int64]bool{}
	for _, h := range snap.Hosts {
		if h.Exclusion != nil && h.Exclusion.Reach.Hidden() {
			hidden[h.ID] = true
		}
	}
	now := r.now()
	var hiddenRules []*rule
	for _, ru := range r.view.Load().rules {
		if ru.ex.Reach.Hidden() && ru.ex.InEffect(now) {
			hiddenRules = append(hiddenRules, ru)
		}
	}
	if len(hidden) == 0 && len(hiddenRules) == 0 {
		return snap, subjects
	}
	// The targets themselves are hidden subjects, whether or not the entity
	// layer has a device or address for them yet: it is rebuilt every
	// reconcile, and until then a new device on a hidden address (or the
	// controller's own exclusion of it) would reach a viewer through the
	// observation log, the change history and the exclusion list.
	for _, ru := range hiddenRules {
		switch ru.ex.Kind {
		case entity.TargetIP:
			if ru.prefix.IsValid() {
				ip := ru.prefix.Addr().String()
				subjects[ip], subjects["ip:"+ip] = true, true
			}
		case entity.TargetMAC:
			subjects[ru.mac], subjects["mac:"+ru.mac] = true, true
		}
		for a := range ru.addrs {
			subjects[a.String()], subjects["ip:"+a.String()] = true, true
		}
	}
	// An address another exclusion names inside a hidden range is hidden
	// too: the controller's no-probe exclusion of a decoy there would
	// otherwise name it. Addresses seen only in the log are matched by the
	// read API (HiddenPrefixes).
	for _, ru := range r.view.Load().rules {
		if ru.ex.Kind != entity.TargetIP || !ru.prefix.IsValid() {
			continue
		}
		ip := ru.prefix.Addr()
		for _, h := range hiddenRules {
			if h.ex.Kind == entity.TargetCIDR && h.prefix.IsValid() && h.prefix.Contains(ip) {
				subjects[ip.String()], subjects["ip:"+ip.String()] = true, true
			}
		}
	}
	addrHidden := func(a entity.Address) bool {
		if a.HostID != nil && hidden[*a.HostID] {
			return true
		}
		ip, err := netip.ParseAddr(a.IP)
		if err != nil {
			return false
		}
		ip = ip.Unmap()
		for _, ru := range hiddenRules {
			if ru.matchIP(ip) || (ru.ex.Kind == entity.TargetMAC && strings.EqualFold(a.MAC, ru.mac)) {
				return true
			}
		}
		return false
	}
	out := entity.Snapshot{Subnets: snap.Subnets}
	for _, h := range snap.Hosts {
		if hidden[h.ID] {
			if v, ok := strings.CutPrefix(h.StableID, "mac:"); ok {
				subjects[v] = true
			} else if v, ok := strings.CutPrefix(h.StableID, "ip:"); ok {
				subjects[v] = true
			}
			subjects[h.StableID] = true
			for _, id := range h.DeviceIDs {
				subjects[id] = true
			}
			continue
		}
		out.Hosts = append(out.Hosts, h)
	}
	for _, i := range snap.Interfaces {
		if hidden[i.HostID] {
			subjects[i.MAC] = true
			continue
		}
		out.Interfaces = append(out.Interfaces, i)
	}
	for _, a := range snap.Addresses {
		if addrHidden(a) {
			// The address, and the key a device on it had before it was
			// known by MAC or identifier: events recorded then carry it.
			subjects[a.IP] = true
			subjects["ip:"+a.IP] = true
			continue
		}
		out.Addresses = append(out.Addresses, a)
	}
	for _, s := range snap.Services {
		if s.HostID != nil && hidden[*s.HostID] {
			continue
		}
		out.Services = append(out.Services, s)
	}
	for _, t := range snap.Topology {
		if hidden[t.HostID] {
			continue
		}
		out.Topology = append(out.Topology, t)
	}
	for _, c := range snap.Conflicts {
		if subjects[c.Subject] {
			continue
		}
		out.Conflicts = append(out.Conflicts, c)
	}
	// The other devices' overridden verdicts stay (2.0 E7): without this,
	// one hidden device emptied the corrections list for everyone (U6).
	for _, d := range snap.Displaced {
		if hidden[d.HostID] {
			continue
		}
		out.Displaced = append(out.Displaced, d)
	}
	return out, subjects
}

// RedactForViewer removes from snap every mark that comes from a hidden
// exclusion. Hide removes the hidden devices themselves; what is left is the
// mark on another host now on a hidden device's last-known address, which
// names the hidden device's MAC, its exclusion and the reason (2.0 B1). For a
// viewer the address is simply probed or not; the hidden exclusion behind it
// stays invisible, as on the subnet map. Call it after Apply and Hide, on a
// snapshot the caller owns.
func RedactForViewer(snap *entity.Snapshot) {
	for i := range snap.Hosts {
		h := &snap.Hosts[i]
		if !slices.ContainsFunc(h.Exclusions, func(m entity.ExclusionMark) bool { return m.FromHidden }) {
			continue
		}
		marks := slices.DeleteFunc(slices.Clone(h.Exclusions), func(m entity.ExclusionMark) bool { return m.FromHidden })
		h.Exclusions, h.Exclusion, h.Ignored = nil, nil, false
		if len(marks) > 0 {
			h.Exclusions = marks
			h.Exclusion = &marks[0]
			h.Ignored = marks[0].Reach.NoAlert()
		}
	}
}

// View returns snap with exclusions applied, and with hidden devices removed
// unless includeHidden is set.
func (r *Registry) View(snap entity.Snapshot, includeHidden bool) entity.Snapshot {
	r.Apply(&snap)
	if includeHidden {
		return snap
	}
	return r.Hide(snap)
}
