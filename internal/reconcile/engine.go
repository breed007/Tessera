package reconcile

import (
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/naming"
	"github.com/breed007/Tessera/internal/netid"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/oui"
)

// highValueAttrs are the attributes whose disagreements are recorded as
// conflicts (§3.3). device_class is the spec's example; os_guess is the other
// classification output worth surfacing.
var highValueAttrs = map[observation.Attribute]bool{
	observation.AttrDeviceClass: true,
	observation.AttrOSGuess:     true,
	observation.AttrModel:       true, // UniFi vs mDNS self-report disagreements are meaningful
	observation.AttrHostname:    true, // a device named differently by mDNS / DHCP / NetBIOS
}

// randomizedConfidencePenalty scales down a host's classification confidence
// when its identity rests only on randomized (locally-administered) MACs (§6).
const randomizedConfidencePenalty = 0.6

// engine performs one full reconciliation: it consumes the observation log and
// produces an entity.Snapshot under the §3.3 rules. It is single-use per
// rebuild; now and the thresholds are fixed for the duration so the result is
// internally consistent.
type engine struct {
	now    time.Time
	params Params

	// operator merge links: secondary stable_id -> primary stable_id. Applied when
	// deriving a host key so both identities fold into one host (§ host merge).
	merges map[string]string

	// source-precedence policy: attribute -> preferred source. When set, that
	// source's value wins the fold for the attribute (manual still overrides).
	precedence map[string]string

	// first-pass identity resolution
	ownerCand map[string]*resolver     // ip -> candidate ip_binding observations (value = mac)
	tenure    map[string][]entity.Span // ip -> when another device held it (foreignSpans), cached
	// Controller-declared honeypots (2.0 E3). decoyPolls holds, per address,
	// the times of the polls that declared it; declared holds the addresses
	// with a controller-origin exclusion in effect now. Only an address in
	// both is a current honeypot: the exclusion is the live record (it
	// survives a controller outage and goes when the controller drops the
	// honeypot), and the log says the controller showed it as a decoy.
	decoyPolls map[string]map[int64]bool
	declared   map[string]bool
	ids        *identities  // device identifiers for addresses with no MAC (identity.go)
	cov        *coverageAcc // which rules and identity probes fired (rules.go, 2.0 E6)

	// second-pass accumulation, keyed by canonical host id ("mac:.." / "ip:..")
	hosts   map[string]*hostAcc
	ifaces  map[string]*ifaceAcc       // mac -> interface accumulator
	addrs   map[string]*addrAcc        // ip -> address accumulator
	svcs    map[string]*entity.Service // hostKey|proto|port -> service
	topo    map[string]*entity.Topology
	subnets map[string]*subnetAcc // cidr|vlan -> subnet accumulator
}

// subnetAcc accumulates a configured network (from subnet_hint observations,
// §4.3). Manual annotations win; otherwise the best source tier provides the
// metadata, while first/last seen span all supporting observations.
type subnetAcc struct {
	cidr      string
	vlan      *int
	name      string
	gateway   string
	source    string
	bestTier  Tier
	haveBest  bool
	firstSeen time.Time
	lastSeen  time.Time
}

type hostAcc struct {
	stableID  string
	macs      map[string]bool
	firstSeen time.Time
	lastSeen  time.Time
	attrs     map[observation.Attribute]*resolver
}

type ifaceAcc struct {
	mac        string
	hostKey    string
	randomized bool
	oui        *resolver
}

type addrAcc struct {
	ip        string
	version   int
	hostKey   string
	mac       string
	state     *resolver // for manual "reserved"
	dhcp      *resolver // DHCP lease class (reserved/dynamic) from the DHCP server
	newest    time.Time // newest supporting observation (drives aging)
	firstSeen time.Time
	lastSeen  time.Time
}

func newEngine(now time.Time, p Params) *engine {
	return &engine{
		now:        now,
		params:     p,
		merges:     map[string]string{},
		precedence: map[string]string{},
		ownerCand:  map[string]*resolver{},
		tenure:     map[string][]entity.Span{},
		decoyPolls: map[string]map[int64]bool{},
		declared:   map[string]bool{},
		ids:        newIdentities(),
		cov:        newCoverageAcc(),
		hosts:      map[string]*hostAcc{},
		ifaces:     map[string]*ifaceAcc{},
		addrs:      map[string]*addrAcc{},
		svcs:       map[string]*entity.Service{},
		topo:       map[string]*entity.Topology{},
		subnets:    map[string]*subnetAcc{},
	}
}

// ── pass 1: current IP→MAC ownership ─────────────────────────────────────────

// observeBinding records an ip_binding candidate so pass 1 can pick the current
// owner MAC of each IP by effective confidence.
func (e *engine) observeBinding(obs observation.Observation) {
	if controllerDecoy(obs) {
		if ip, _, err := netid.NormalizeIP(obs.Subject); err == nil {
			if e.decoyPolls[ip] == nil {
				e.decoyPolls[ip] = map[int64]bool{}
			}
			e.decoyPolls[ip][obs.ObservedAt.UnixNano()] = true
		}
		return
	}
	if obs.Attribute != observation.AttrIPBinding || obs.SubjectType != observation.SubjectMAC {
		return
	}
	ip, _, err := netid.NormalizeIP(obs.Value)
	if err != nil {
		return
	}
	r := e.ownerCand[ip]
	if r == nil {
		r = &resolver{}
		e.ownerCand[ip] = r
	}
	r.add(e.score(obs))
}

// currentOwner returns the MAC that currently owns ip, if any. The binding is
// the highest effective-confidence ip_binding for that IP — handling DHCP
// reassignment (the most recent/strongest binding wins). The owner MAC is the
// observation's subject (ip_binding is keyed by MAC subject, IP value).
func (e *engine) currentOwner(ip string) (string, bool) {
	// A current honeypot address has no owner MAC, whatever answers ARP for
	// it. The gateway that hosts the honeypot answers for the address itself,
	// so without this the decoy class would land on the gateway and the
	// gateway would be shown holding the honeypot's address.
	if e.isDecoy(ip) {
		return "", false
	}
	r := e.ownerCand[ip]
	if r == nil {
		return "", false
	}
	// Ownership is confidence-based (not manual-authoritative): a hand-entered
	// binding must not yank an IP off a live, higher-confidence owner.
	w, ok := r.winnerByConfidence()
	if !ok {
		return "", false
	}
	return w.obs.Subject, true
}

// beforeTenure reports whether obs, recorded against ip, belongs to another
// holder of the address than the device it is keyed to now (2.0 B2), so the
// fact (a name, an OS, a port, an operator's note) stays off that device.
// Without this a hidden device's name lands on the next device at its
// address, or on the previous holder when it comes back, where viewers see
// it. See foreignSpans for what counts as another holder.
func (e *engine) beforeTenure(ip string, obs observation.Observation) bool {
	return entity.InSpans(e.foreignSpans(ip), obs.ObservedAt)
}

// foreignSpans returns, cached, the times at which ip was held by a device
// other than the one it is keyed to now:
//
//   - each run of bindings by another MAC (consecutive in time, with no
//     binding by the owner between them), widened by coWindow on both sides,
//     because one pass records a name seconds before or after the binding
//     that goes with it. A binding with one by the owner inside coWindow is
//     not another holder's: the two hold the address together, so it ends a
//     run instead of extending it;
//   - each episode of an identifier on ip that is not the current device's
//     (another group, not anchored to the owner, and no longer claiming the
//     address), widened the same way;
//   - before the owner's first binding, when another holder came before it:
//     up to coWindow before that binding, or up to the binding itself when
//     the earlier holder was seen inside that window.
//
// An address no other device held keeps everything: a device first seen by
// address keeps its history when it gains a MAC, and a device that returns to
// its old address keeps what was recorded during its own earlier tenure.
func (e *engine) foreignSpans(ip string) []entity.Span {
	if s, ok := e.tenure[ip]; ok {
		return s
	}
	owner, owned := e.currentOwner(ip)
	var spans []entity.Span
	var first time.Time  // the owner's first binding
	var lastCo time.Time // the latest co-held binding by another MAC before first
	if owned {
		cands := slices.Clone(e.ownerCand[ip].cands)
		sort.SliceStable(cands, func(a, b int) bool { return cands[a].obs.ObservedAt.Before(cands[b].obs.ObservedAt) })
		var mineAt []time.Time
		last := map[string]time.Time{} // each MAC's last binding to ip
		for _, c := range cands {
			last[c.obs.Subject] = c.obs.ObservedAt
		}
		for _, c := range cands {
			if c.obs.Subject == owner {
				mineAt = append(mineAt, c.obs.ObservedAt)
			}
		}
		if len(mineAt) > 0 {
			first = mineAt[0]
		}
		inRun := false
		for _, c := range cands {
			t := c.obs.ObservedAt
			if c.obs.Subject == owner {
				inRun = false
				continue
			}
			if coHeld(mineAt, t, last[c.obs.Subject]) {
				// The owner answered for the address inside the same window:
				// the two hold it together (a MAC-translating extender, a
				// shared VRRP or CARP address), and a fact recorded then is
				// as much the owner's as the other's (2.0 B2 follow-up).
				if t.Before(first) || t.Equal(first) {
					lastCo = t
				}
				inRun = false
				continue
			}
			if !inRun {
				spans = append(spans, entity.Span{From: t.Add(-coWindow), To: t.Add(coWindow)})
				inRun = true
			} else {
				spans[len(spans)-1].To = t.Add(coWindow)
			}
		}
	}
	// With a MAC owner, an identifier is the owner's only when its group is
	// anchored to that MAC; one still claiming the address is a device the
	// MAC took it from. With none, the identifiers keying it now are its own.
	current := e.ids.ipGroup[ip]
	mine := func(g *idGroup, id string) bool {
		if owned {
			return g.anchor == owner
		}
		return g == current || containsString(e.ids.ipLatest[ip], id)
	}
	for _, id := range sortedKeys(e.ids.episodes) {
		eps, ok := e.ids.episodes[id][ip]
		g := e.ids.groupOf(id)
		if !ok || g == nil || mine(g, id) {
			continue
		}
		for _, ep := range eps {
			spans = append(spans, entity.Span{From: ep.first.Add(-coWindow), To: ep.last.Add(coWindow)})
		}
	}
	if owned {
		var prev time.Time // the latest sign of another holder before the owner's first binding
		for _, sp := range spans {
			if end := sp.To.Add(-coWindow); !end.After(first) && end.After(prev) {
				prev = end
			}
		}
		if lastCo.After(prev) {
			prev = lastCo
		}
		switch {
		case prev.IsZero():
		case prev.After(first.Add(-coWindow)):
			spans = append(spans, entity.Span{To: first})
		default:
			spans = append(spans, entity.Span{To: first.Add(-coWindow)})
		}
	}
	e.tenure[ip] = spans
	return spans
}

// coHeld reports whether another MAC's binding at t is shared with the
// owner, bound at the sorted times mine: the owner answered for the address
// within coWindow of t, and answers again at or after t while that MAC is
// still binding (no later than its last binding, last). The second test
// tells a shared address from a handover: a newcomer that binds minutes
// after the old holder's last binding is not sharing with it, even when the
// old holder returns once the newcomer has gone (2.0 B2 follow-up).
func coHeld(mine []time.Time, t, last time.Time) bool {
	cmp := func(a, b time.Time) int { return a.Compare(b) }
	i, _ := slices.BinarySearchFunc(mine, t.Add(-coWindow), cmp)
	if i >= len(mine) || mine[i].After(t.Add(coWindow)) {
		return false
	}
	j, _ := slices.BinarySearchFunc(mine, t, cmp)
	return j < len(mine) && !mine[j].After(last)
}

// hostKeyFor maps an observation's subject to its canonical host identity (§3.3):
// MAC is primary; an IP folds into its current owner MAC, else into the
// identity its device published (identity.go), else a provisional ip-keyed host.
func (e *engine) hostKeyFor(obs observation.Observation) (string, bool) {
	switch obs.SubjectType {
	case observation.SubjectMAC:
		return e.canonical("mac:" + obs.Subject), true
	case observation.SubjectIPv4, observation.SubjectIPv6:
		return e.canonical(e.ipKey(obs.Subject)), true
	default:
		return "", false
	}
}

// canonical follows operator merge links (secondary → primary) so merged
// identities resolve to one host. Guards against cycles and self-links.
func (e *engine) canonical(key string) string {
	seen := map[string]bool{}
	for {
		next, ok := e.merges[key]
		if !ok || next == "" || next == key || seen[key] {
			return key
		}
		seen[key] = true
		key = next
	}
}

// ── pass 2: accumulate ───────────────────────────────────────────────────────

func (e *engine) apply(obs observation.Observation) {
	// subnet_hint describes a network, not a host/address — fold it separately
	// (§4.3: configured networks seed the subnets table).
	if obs.Attribute == observation.AttrSubnetHint {
		e.applySubnet(obs)
		return
	}

	if e.staleDeclaration(obs) {
		return
	}
	if obs.SubjectType == observation.SubjectHost {
		e.applyHostSubject(obs)
		return
	}
	hk, ok := e.hostKeyFor(obs)
	if !ok {
		return
	}
	h := e.host(hk)
	touch(&h.firstSeen, &h.lastSeen, obs.ObservedAt)

	switch obs.SubjectType {
	case observation.SubjectMAC:
		e.applyMAC(h, obs)
	case observation.SubjectIPv4, observation.SubjectIPv6:
		e.applyIP(h, obs)
	}
}

func (e *engine) applyMAC(h *hostAcc, obs observation.Observation) {
	mac := obs.Subject
	h.macs[mac] = true
	iface := e.iface(mac, h.stableID)

	switch obs.Attribute {
	case observation.AttrIPBinding:
		ip, ver, err := netid.NormalizeIP(obs.Value)
		if err != nil || e.isDecoy(ip) {
			// A honeypot address stays on its own ip-keyed host (currentOwner).
			return
		}
		a := e.addr(ip, ver, h.stableID)
		a.mac = mac
		e.support(a, obs.ObservedAt)

	case observation.AttrOUIVendor:
		// §6: never trust a synthetic OUI from a randomized MAC.
		if !iface.randomized {
			iface.oui.add(e.score(obs))
		}

	case observation.AttrHostname, observation.AttrDeviceClass, observation.AttrOSGuess, observation.AttrOSVersion, observation.AttrFirmware, observation.AttrModel,
		observation.AttrDisplayName, observation.AttrIsExpected, observation.AttrIgnored, observation.AttrTags, observation.AttrNotes, observation.AttrIcon:
		e.hostAttr(h, obs)

	case observation.AttrSwitchPort:
		e.applyTopology(h, obs)
	case observation.AttrVLANMembership:
		e.applyVLAN(h, obs)
	}
}

// applyHostSubject folds an annotation recorded against a host key (an
// identifier-keyed host has no MAC or address of its own to carry it). The key
// is resolved through alias, so the annotation follows the host when its key
// changes. Only annotation attributes are accepted: a host key is not a place
// a collector reports what it saw.
func (e *engine) applyHostSubject(obs observation.Observation) {
	switch obs.Attribute {
	case observation.AttrDisplayName, observation.AttrDeviceClass, observation.AttrModel, observation.AttrIsExpected,
		observation.AttrTags, observation.AttrNotes, observation.AttrIcon:
	default:
		return
	}
	for _, k := range e.alias(obs.Subject) {
		h := e.host(e.canonical(k))
		touch(&h.firstSeen, &h.lastSeen, obs.ObservedAt)
		e.hostAttr(h, obs)
	}
}

func (e *engine) applyIP(h *hostAcc, obs observation.Observation) {
	ip, ver, err := netid.NormalizeIP(obs.Subject)
	if err != nil {
		return
	}
	a := e.addr(ip, ver, h.stableID)

	// A fact about the device (a name, an OS, a port, an operator's note) that
	// was recorded against the address before its owner held it describes the
	// previous holder, not the owner (2.0 B2). Without this a hidden device's
	// name lands on the next device at its address, where viewers see it.
	// What the address itself carries (liveness, a reservation, the lease)
	// still counts.
	if e.beforeTenure(ip, obs) {
		switch obs.Attribute {
		case observation.AttrLiveness, observation.AttrFirstSeen, observation.AttrLastSeen,
			observation.AttrReservation, observation.AttrDHCPLease, observation.AttrIPBinding:
		default:
			return
		}
	}

	switch obs.Attribute {
	case observation.AttrLiveness, observation.AttrFirstSeen, observation.AttrLastSeen:
		e.support(a, obs.ObservedAt)
	case observation.AttrHostname:
		e.hostAttr(h, obs)
		e.support(a, obs.ObservedAt)
	case observation.AttrDeviceClass, observation.AttrOSGuess, observation.AttrOSVersion, observation.AttrTCPBehavior, observation.AttrModel,
		observation.AttrDisplayName, observation.AttrIsExpected, observation.AttrIgnored, observation.AttrTags, observation.AttrNotes, observation.AttrIcon:
		// IP-subject classification (SNMP), behavioral fingerprint, and IP-keyed
		// manual annotations.
		e.hostAttr(h, obs)
	case observation.AttrReservation:
		// Manual reservation of an address (§3.2); folded by ageState.
		a.state.add(e.score(obs))
		e.support(a, obs.ObservedAt)
	case observation.AttrDHCPLease:
		// DHCP server's lease class (reserved/dynamic); keeps the address alive too.
		a.dhcp.add(e.score(obs))
		e.support(a, obs.ObservedAt)
	case observation.AttrOpenPort:
		e.support(a, obs.ObservedAt)
		e.applyService(h, obs)
	case observation.AttrServiceBanner:
		e.support(a, obs.ObservedAt)
		e.applyBanner(h, obs)
	case observation.AttrIPBinding:
		// IP-subject binding (value = mac); already handled in pass 1 ownership.
		e.support(a, obs.ObservedAt)
	}
}

// ── accessors ────────────────────────────────────────────────────────────────

func (e *engine) host(key string) *hostAcc {
	h := e.hosts[key]
	if h == nil {
		h = &hostAcc{stableID: key, macs: map[string]bool{}, attrs: map[observation.Attribute]*resolver{}}
		e.hosts[key] = h
	}
	return h
}

func (e *engine) hostAttr(h *hostAcc, obs observation.Observation) {
	// device_class is normalized HERE, as it enters the accumulator, and nowhere
	// downstream. Normalizing only at the fold left conflict detection comparing
	// raw spellings, so UniFi's "NAS" and mDNS's "nas" folded to one class and
	// then opened a conflict between two spellings of it — an unresolvable
	// disagreement about nothing. One normalization point means the winner,
	// precedence, and conflicts all reason about the same value.
	//
	// The log itself is untouched; this is the in-memory copy. A value that
	// normalizes to nothing (a behavioral statement, not a class) contributes
	// no candidate at all, so it can neither win nor leave provenance behind.
	if obs.Attribute == observation.AttrDeviceClass {
		obs.Value = deviceclass.Normalize(obs.Value)
		if obs.Value == "" {
			return
		}
	}
	// A model that names a component (a Wi-Fi or cellular module's maker and
	// chip) says what is inside the device, not what the device is, so it is
	// no candidate at all (2.0 E5). Any product name for the device then wins
	// whatever its rank, and with none the model stays empty rather than
	// naming the part. Dropped here, like an unclassifiable device_class, so
	// the winner, the precedence setting and conflicts all see the same set.
	// The log keeps the value; an operator who types one in is believed.
	//
	// A model is upstream text, so it is cleaned of control and format
	// characters first (naming.Clean); one that is nothing else is no
	// candidate either.
	if obs.Attribute == observation.AttrModel {
		obs.Value = naming.Clean(obs.Value)
		if obs.Value == "" || (obs.Source != observation.SourceManual && naming.IsComponent(obs.Value)) {
			return
		}
	}
	r := h.attrs[obs.Attribute]
	if r == nil {
		r = &resolver{}
		h.attrs[obs.Attribute] = r
	}
	r.add(e.score(obs))
}

func (e *engine) iface(mac, hostKey string) *ifaceAcc {
	i := e.ifaces[mac]
	if i == nil {
		i = &ifaceAcc{mac: mac, hostKey: hostKey, randomized: netid.IsLocallyAdministered(mac), oui: &resolver{}}
		e.ifaces[mac] = i
	}
	return i
}

func (e *engine) addr(ip string, ver int, hostKey string) *addrAcc {
	a := e.addrs[ip]
	if a == nil {
		a = &addrAcc{ip: ip, version: ver, hostKey: hostKey, state: &resolver{}, dhcp: &resolver{}}
		e.addrs[ip] = a
	}
	// Re-home the address to the latest resolved host key (current owner).
	a.hostKey = hostKey
	return a
}

// support records that an observation at t keeps the address alive; tracks the
// newest supporting timestamp (for aging) and first/last seen.
func (e *engine) support(a *addrAcc, t time.Time) {
	if t.After(a.newest) {
		a.newest = t
	}
	touch(&a.firstSeen, &a.lastSeen, t)
}

func (e *engine) applyService(h *hostAcc, obs observation.Observation) {
	proto, port, ok := parseProtoPort(obs.Value)
	if !ok {
		return
	}
	key := h.stableID + "|" + proto + "|" + strconv.Itoa(port)
	if _, exists := e.svcs[key]; !exists {
		e.svcs[key] = &entity.Service{Proto: proto, Port: port, Source: string(obs.Source)}
	}
	if obs.ObservedAt.After(e.svcs[key].LastSeen) {
		e.svcs[key].LastSeen = obs.ObservedAt
		e.svcs[key].Source = string(obs.Source)
	}
}

// applyBanner attaches a service banner (from the active prober) to its service.
// The value is encoded "<proto>/<port>|<banner>"; the service is created if the
// open_port observation hasn't been folded yet.
func (e *engine) applyBanner(h *hostAcc, obs observation.Observation) {
	head, banner, found := strings.Cut(obs.Value, "|")
	if !found {
		return
	}
	proto, port, ok := parseProtoPort(head)
	if !ok {
		return
	}
	key := h.stableID + "|" + proto + "|" + strconv.Itoa(port)
	svc := e.svcs[key]
	if svc == nil {
		svc = &entity.Service{Proto: proto, Port: port, Source: string(obs.Source)}
		e.svcs[key] = svc
	}
	// Take the banner from the newest observation that carries one (independent
	// of the open_port that may have set LastSeen at the same instant).
	if svc.Banner == "" || obs.ObservedAt.After(svc.LastSeen) {
		svc.Banner = banner
	}
	if obs.ObservedAt.After(svc.LastSeen) {
		svc.LastSeen = obs.ObservedAt
	}
}

func (e *engine) applyTopology(h *hostAcc, obs observation.Observation) {
	sw, port, speed := splitSwitchPort(obs.Value)
	key := h.stableID + "|" + sw + "|" + port
	t := e.topo[key]
	if t == nil {
		t = &entity.Topology{Switch: sw, SwitchPort: port, Speed: speed, Source: string(obs.Source)}
		e.topo[key] = t
	} else if speed != "" {
		t.Speed = speed
	}
}

// applySubnet folds a subnet_hint into the subnets accumulator, keyed by
// (cidr, vlan). Manual annotations are authoritative; otherwise the lowest
// (best) source tier supplies the metadata.
func (e *engine) applySubnet(obs observation.Observation) {
	hint, err := observation.ParseSubnetHint(obs.Value)
	if err != nil || hint.CIDR == "" {
		return
	}
	key := hint.CIDR + "|" + vlanKey(hint.VLAN)
	acc := e.subnets[key]
	if acc == nil {
		acc = &subnetAcc{cidr: hint.CIDR, vlan: hint.VLAN}
		e.subnets[key] = acc
	}
	touch(&acc.firstSeen, &acc.lastSeen, obs.ObservedAt)

	isManual := obs.Source == observation.SourceManual
	tier := tierFor(obs)
	if !acc.haveBest || isManual || tier < acc.bestTier {
		acc.name = hint.Name
		acc.gateway = hint.Gateway
		acc.source = string(obs.Source)
		acc.bestTier = tier
		acc.vlan = hint.VLAN
		acc.haveBest = true
	}
}

func (e *engine) applyVLAN(h *hostAcc, obs observation.Observation) {
	v, err := strconv.Atoi(strings.TrimSpace(obs.Value))
	if err != nil {
		return
	}
	// Attach the VLAN to any topology rows for this host (best effort, M3.5
	// finalizes the UniFi mapping).
	for key, t := range e.topo {
		if strings.HasPrefix(key, h.stableID+"|") {
			vv := v
			t.VLAN = &vv
		}
	}
}

func (e *engine) score(obs observation.Observation) scored {
	if portOnlyVerdict(obs) && obs.Confidence > observation.PortOnlyCap {
		obs.Confidence = observation.PortOnlyCap
	}
	return scored{
		obs:  obs,
		eff:  effective(obs.Confidence, obs.ObservedAt, e.now, e.params.ConfidenceHalfLife),
		tier: tierFor(obs),
	}
}

// isDecoy reports whether ip is a current controller-declared honeypot: the
// controller showed it as a decoy and its controller exclusion is in effect.
// Both inputs come from the database (the log and the exclusions table), so
// a replay with a pinned clock gives the same answer every time.
func (e *engine) isDecoy(ip string) bool {
	return e.declared[ip] && len(e.decoyPolls[ip]) > 0
}

// staleDeclaration reports whether obs is part of a honeypot declaration
// (the decoy class or model from a poll that declared the address) that must
// not be folded: the address is no longer a current honeypot and now belongs
// to a device. The declaration describes the honeypot, never the device that
// took the address over. With no owner MAC it still folds into the address's
// own ip-keyed host, which then ages out like any other.
func (e *engine) staleDeclaration(obs observation.Observation) bool {
	if obs.Source != observation.SourceUniFi ||
		(obs.SubjectType != observation.SubjectIPv4 && obs.SubjectType != observation.SubjectIPv6) {
		return false
	}
	ip, _, err := netid.NormalizeIP(obs.Subject)
	if err != nil || !e.decoyPolls[ip][obs.ObservedAt.UnixNano()] || e.isDecoy(ip) {
		return false
	}
	_, owned := e.currentOwner(ip)
	return owned
}

// controllerDecoy reports whether obs is a controller declaring an address a
// honeypot: the UniFi poller's decoy class on an IP subject (2.0 E3).
func controllerDecoy(obs observation.Observation) bool {
	return obs.Source == observation.SourceUniFi &&
		(obs.SubjectType == observation.SubjectIPv4 || obs.SubjectType == observation.SubjectIPv6) &&
		obs.Attribute == observation.AttrDeviceClass && deviceclass.Normalize(obs.Value) == deviceclass.Decoy
}

// portOnlyVerdict reports whether a logged observation is a verdict that
// rests on an open port alone (2.0 E3). The prober caps these when it emits
// them, but the log keeps what older builds recorded (lockdownd at 72), and
// entities are rebuilt from the log, so the cap is applied here too and
// takes effect on the next reconcile without a migration.
//
// From the active_tcp source, the only class or OS verdicts are lockdownd's
// ("mobile device", "iOS") and the SSH distribution read from a banner, which
// never says iOS. The collector's verdict audit lists every port-only rule; a
// new one that reaches the log under an existing source belongs here too.
func portOnlyVerdict(obs observation.Observation) bool {
	if obs.Source != observation.SourceActiveTCP {
		return false
	}
	switch obs.Attribute {
	case observation.AttrDeviceClass:
		return true
	case observation.AttrOSGuess:
		return obs.Value == "iOS"
	}
	return false
}

// ── finalize: build the deterministic snapshot ───────────────────────────────

func (e *engine) snapshot() (entity.Snapshot, []conflictRec) {
	var snap entity.Snapshot
	var conflicts []conflictRec

	// Subnets first: addresses below resolve their subnet_id by membership.
	subnetKeys := sortedKeys(e.subnets)
	var members []subnetMember
	for i, k := range subnetKeys {
		s := e.subnets[k]
		id := int64(i + 1)
		snap.Subnets = append(snap.Subnets, entity.Subnet{
			ID:        id,
			CIDR:      s.cidr,
			VLANID:    s.vlan,
			Name:      s.name,
			Source:    s.source,
			Gateway:   s.gateway,
			FirstSeen: s.firstSeen,
			LastSeen:  s.lastSeen,
		})
		if _, ipnet, err := net.ParseCIDR(s.cidr); err == nil && ipnet != nil {
			members = append(members, subnetMember{id: id, net: ipnet})
		}
	}

	// Stable host ids: sort by stable_id.
	hostKeys := sortedKeys(e.hosts)
	deviceIDs := e.hostDeviceIDs()
	hostID := map[string]int64{}
	for i, k := range hostKeys {
		hostID[k] = int64(i + 1)
	}

	// Per-host open ports & banners (inputs for the generic-inference layer).
	portsByHost := map[string][]int{}
	bannersByHost := map[string][]string{}
	// Walked in key order, not map order: banner order decides the order of the
	// rule names an inferred class records, and a replay that lists the same
	// rules in a different order each run would show up in `tessera diff` as a
	// change that is not one.
	for _, key := range sortedKeys(e.svcs) {
		sv := e.svcs[key]
		hk := strings.SplitN(key, "|", 2)[0]
		if sv.Proto == "tcp" {
			portsByHost[hk] = append(portsByHost[hk], sv.Port)
		}
		if sv.Banner != "" {
			bannersByHost[hk] = append(bannersByHost[hk], sv.Banner)
		}
	}

	for _, k := range hostKeys {
		h := e.hosts[k]
		host := entity.Host{
			ID:        hostID[k],
			StableID:  h.stableID,
			FirstSeen: h.firstSeen,
			LastSeen:  h.lastSeen,
			DeviceIDs: deviceIDs[k],
		}
		// Display name: an explicit manual display_name annotation wins; otherwise
		// fall back to the best discovered hostname.
		if w, ok := winnerValue(h.attrs[observation.AttrDisplayName]); ok {
			host.DisplayName = w
		} else if w, ok := winnerValuePref(h.attrs[observation.AttrHostname], e.precedence["hostname"]); ok {
			host.DisplayName = w
		}
		// Human annotations (§3.2): authoritative, manual-only in practice.
		if w, ok := winnerValue(h.attrs[observation.AttrIsExpected]); ok {
			host.IsExpected = w == "true"
		}
		// AttrIgnored is no longer folded: since 2.0 a device is kept out of
		// review by a no-alert exclusion, applied when hosts are read. The 1.x
		// flag was migrated to one, and old log rows stay valid but inert.
		if w, ok := winnerValue(h.attrs[observation.AttrTags]); ok && w != "" {
			host.Tags = strings.Split(w, ",")
		}
		if w, ok := winnerValue(h.attrs[observation.AttrNotes]); ok {
			host.Notes = w
		}
		if w, ok := winnerValue(h.attrs[observation.AttrIcon]); ok {
			host.Icon = w
		}
		if w, ok := winnerValue(h.attrs[observation.AttrFirmware]); ok {
			host.Firmware = w
		}
		// The model passes the specificity guard after the ranking (and after
		// the source-precedence setting): a less specific form of a value never
		// displaces it. A component name never reached the resolver at all; see
		// hostAttr.
		if s, ok := winnerScoredPref(h.attrs[observation.AttrModel], e.precedence["model"]); ok {
			host.Model = h.attrs[observation.AttrModel].mostSpecific(s).obs.Value
		}
		// The operating system a source stronger than an open port stated.
		// A port-only class that it contradicts gives way (see votePorts):
		// to the best other class, or failing that to inference, which is
		// told the same OS.
		statedOS := ""
		if s, ok := winnerScoredPref(h.attrs[observation.AttrOSGuess], e.precedence["os_guess"]); ok && !portOnlyVerdict(s.obs) {
			statedOS = s.obs.Value
		}
		classRes := h.attrs[observation.AttrDeviceClass]
		s, ok := winnerScoredPref(classRes, e.precedence["device_class"])
		if ok && portOnlyVerdict(s.obs) {
			if implied := impliedClass(statedOS); implied != "" && implied != s.obs.Value {
				// A near-zero observation is no better than inference: the
				// fallback must clear the floor a conflict needs.
				s, ok = classRes.bestExcept(portOnlyVerdict, conflictFloor)
			}
		}
		if ok {
			// Normalized at the FOLD, not at emission. Collectors disagree on
			// spelling, third-party enrichment has its own taxonomy, and the log
			// is append-only — so the one place every value must pass through is
			// the only place a vocabulary can be enforced. It also means the fix
			// is retroactive: entities rebuild from the log, so a normalization
			// added today corrects every stored classification on the next
			// reconcile, with no migration.
			host.DeviceClass = s.obs.Value // already canonical — see hostAttr
			host.DeviceClassBy = string(s.obs.Source)
			host.Confidence = e.hostConfidence(h, s)
		}
		// The confidence is the class's when there is one, else the OS's. It
		// is owned by whichever set it, even at 0: a stated class whose
		// confidence has decayed to nothing keeps that figure rather than
		// showing the OS's under the class's name (2.0 B2).
		confOwned := host.DeviceClass != ""
		if s, ok := winnerScoredPref(h.attrs[observation.AttrOSGuess], e.precedence["os_guess"]); ok {
			host.OSGuess = s.obs.Value
			host.OSGuessBy = string(s.obs.Source)
			if !confOwned {
				host.Confidence = e.hostConfidence(h, s)
				confOwned = true
			}
		}
		// os_version is contested on its own evidence but only ATTACHES to an OS
		// name the same source stated. Without that guard a version derived for
		// one family can end up rendered against another — an AirPlay-derived
		// "26.6" printed after a UniFi-fingerprinted "Windows" — which reads as a
		// fact and is not one. A version with no corroborating name is dropped
		// rather than shown alone: "26.6" on its own means nothing to a reader.
		if w, ok := winnerScored(h.attrs[observation.AttrOSVersion]); ok &&
			sourceAsserted(h.attrs[observation.AttrOSGuess], w.obs.Source, host.OSGuess) {
			host.OSVersion = w.obs.Value
		}
		// Generic inference (§6): for anything the authoritative collectors left
		// unclassified, derive a Hardware/Device and OS from the weak signals and
		// fill only the gaps. Capped low, so a real signal is never overridden.
		//
		// Never on a decoy: its open ports are bait, chosen to look like
		// services, so anything inferred from them describes the bait rather
		// than the device. The captured gateway honeypot otherwise reads as
		// "Windows" from a port 445 that never answered.
		//
		// Inference runs on every other host, classified or not, so rule
		// coverage (2.0 E6) can count every host a rule's evidence matches.
		// Its answer is still used only where there is a gap.
		var res inferResult
		if host.DeviceClass != deviceclass.Decoy {
			res = infer(inferInput{
				openPorts:   portsByHost[k],
				banners:     bannersByHost[k],
				vendor:      e.hostVendor(h),
				hostname:    inferHostname(h),
				dhcpVendor:  hostAttrValue(h, observation.AttrDHCPVendor),
				tcpBehavior: hostAttrValue(h, observation.AttrTCPBehavior),
				statedOS:    statedOS,
			})
			if host.DeviceClass == "" && res.deviceClass != "" {
				host.DeviceClass = deviceclass.Normalize(res.deviceClass)
				// Record the rules, not just the source. "inferred" alone says
				// nothing a contributor can act on; the rule names are what an
				// issue quotes and what a fix greps for.
				host.DeviceClassBy = string(observation.SourceInferred)
				host.DeviceClassRules = res.deviceRules
				if !confOwned {
					host.Confidence = res.deviceConf
					confOwned = true
				}
			}
			if host.OSGuess == "" && res.osGuess != "" {
				host.OSGuess = res.osGuess
				host.OSGuessBy = string(observation.SourceInferred)
				host.OSGuessRules = res.osRules
				if !confOwned {
					host.Confidence = res.osConf
				}
			}
			e.cov.recordHost(host, res.fired)
		}
		// What the operator's hand-set values displaced (2.0 E7).
		snap.Displaced = append(snap.Displaced, e.displaced(h, host.ID, res)...)
		// Record conflicts on the high-value attributes.
		for attr := range highValueAttrs {
			conflicts = append(conflicts, e.collectConflicts(h.stableID, h.attrs[attr])...)
		}
		snap.Hosts = append(snap.Hosts, host)
	}

	// Interfaces: sort by mac.
	ifaceMacs := sortedKeys(e.ifaces)
	for i, mac := range ifaceMacs {
		ia := e.ifaces[mac]
		iface := entity.Interface{
			ID:           int64(i + 1),
			HostID:       hostID[ia.hostKey],
			MAC:          mac,
			IsRandomized: ia.randomized,
		}
		if v, ok := winnerValue(ia.oui); ok {
			iface.OUIVendor = v
		} else if !iface.IsRandomized {
			// Offline OUI fallback (§7): always-available vendor attribution that
			// depends on no external service. Skipped for randomized MACs (§6).
			if v, ok := oui.Lookup(mac); ok {
				iface.OUIVendor = v
			}
		}
		// The registry's legal name is evidence and stays in the log as
		// reported; what is stored and shown is the company's name without its
		// legal form (2.0 E5). Inference still reads the raw value (hostVendor),
		// so a vendor rule written against a registry name keeps matching.
		iface.OUIVendor = naming.Vendor(iface.OUIVendor)
		snap.Interfaces = append(snap.Interfaces, iface)
	}
	e.deviceMakers(&snap)

	// Addresses: sort by (version, ip).
	addrIPs := sortedKeys(e.addrs)
	sort.SliceStable(addrIPs, func(i, j int) bool {
		ai, aj := e.addrs[addrIPs[i]], e.addrs[addrIPs[j]]
		if ai.version != aj.version {
			return ai.version < aj.version
		}
		return ai.ip < aj.ip
	})
	for i, ip := range addrIPs {
		a := e.addrs[ip]
		addr := entity.Address{
			ID:        int64(i + 1),
			IP:        a.ip,
			IPVersion: a.version,
			MAC:       a.mac,
			State:     e.ageState(a),
			FirstSeen: a.firstSeen,
			LastSeen:  a.lastSeen,
			Foreign:   e.foreignSpans(ip),
		}
		if w, ok := a.dhcp.winner(); ok {
			addr.DHCP = w.obs.Value
		}
		if id, ok := hostID[a.hostKey]; ok {
			addr.HostID = &id
		}
		if sid, ok := subnetForIP(a.ip, members); ok {
			addr.SubnetID = &sid
		}
		snap.Addresses = append(snap.Addresses, addr)
	}

	// Services & topology, deterministically ordered.
	for _, key := range sortedKeys(e.svcs) {
		sv := *e.svcs[key]
		hk := strings.SplitN(key, "|", 2)[0]
		if id, ok := hostID[hk]; ok {
			sv.HostID = &id
		}
		sv.ID = int64(len(snap.Services) + 1)
		snap.Services = append(snap.Services, sv)
	}
	for _, key := range sortedKeys(e.topo) {
		tp := *e.topo[key]
		hk := strings.SplitN(key, "|", 2)[0]
		tp.HostID = hostID[hk]
		tp.ID = int64(len(snap.Topology) + 1)
		snap.Topology = append(snap.Topology, tp)
	}

	return snap, conflicts
}

// ageState transitions an address active→stale→free by the age of its newest
// supporting observation (§3.3). reserved is a manual annotation.
func (e *engine) ageState(a *addrAcc) entity.AddressState {
	if w, ok := a.state.winner(); ok && w.obs.Source == observation.SourceManual && w.obs.Value == "reserved" {
		return entity.StateReserved
	}
	if a.newest.IsZero() {
		return entity.StateFree
	}
	age := e.now.Sub(a.newest)
	switch {
	case age <= e.params.StaleAfter:
		return entity.StateActive
	case age <= e.params.FreeAfter:
		return entity.StateStale
	default:
		return entity.StateFree
	}
}

// deviceMakers replaces a radio-module maker shown as a device's vendor with
// the device's own maker, where Tessera knows it (2.0 B1). A device built
// around a Wi-Fi or cellular module carries the module maker's OUI, so the
// registry names the module maker. When the device's model begins with the
// name of a company the registry gives for another device on this network,
// that company made it (naming.Maker). Otherwise the module maker stays: it
// is what the registry says, and nothing better is known.
func (e *engine) deviceMakers(snap *entity.Snapshot) {
	var makers []string
	seen := map[string]bool{}
	for _, i := range snap.Interfaces {
		if v := i.OUIVendor; v != "" && !seen[v] && !naming.IsComponent(v) {
			seen[v] = true
			makers = append(makers, v)
		}
	}
	sort.Strings(makers)
	model := map[int64]string{}
	for _, h := range snap.Hosts {
		model[h.ID] = h.Model
	}
	for i := range snap.Interfaces {
		iface := &snap.Interfaces[i]
		if iface.OUIVendor == "" || !naming.IsComponent(iface.OUIVendor) {
			continue
		}
		if mk := naming.Maker(model[iface.HostID], makers); mk != "" {
			iface.OUIVendor = mk
		}
	}
}

// hostVendor returns the best OUI vendor across a host's interfaces — a resolved
// oui_vendor observation if present, else the offline OUI table — for inference.
func (e *engine) hostVendor(h *hostAcc) string {
	macs := make([]string, 0, len(h.macs))
	for mac := range h.macs {
		macs = append(macs, mac)
	}
	sort.Strings(macs)
	for _, mac := range macs {
		ia := e.ifaces[mac]
		if ia == nil || ia.randomized {
			continue
		}
		if v, ok := winnerValue(ia.oui); ok && v != "" {
			return v
		}
		if v, ok := oui.Lookup(mac); ok && v != "" {
			return v
		}
	}
	return ""
}

// inferHostname returns the best discovered hostname for inference (the resolved
// hostname observation; not a manual display_name, which carries no device hint).
func inferHostname(h *hostAcc) string {
	v, _ := winnerValue(h.attrs[observation.AttrHostname])
	return v
}

// hostAttrValue returns the winning value of a host attribute, or "".
func hostAttrValue(h *hostAcc, attr observation.Attribute) string {
	v, _ := winnerValue(h.attrs[attr])
	return v
}

// randomizedFactor down-weights classification confidence for hosts whose
// identity rests only on randomized MACs (§6).
func (e *engine) randomizedFactor(h *hostAcc) float64 {
	if len(h.macs) == 0 {
		return 1
	}
	for mac := range h.macs {
		if !netid.IsLocallyAdministered(mac) {
			return 1 // at least one globally-unique MAC → trust normally
		}
	}
	return randomizedConfidencePenalty
}

type conflictRec struct {
	subject   string
	attribute string
	valueA    string
	sourceA   string
	countA    int
	lastA     time.Time
	valueB    string
	sourceB   string
	countB    int
	lastB     time.Time
	openedAt  time.Time
	// confA and confB are the confidence of the observation that speaks for
	// each side, as reported (after the port-only cap), not decayed.
	confA, confB int
}

func (e *engine) collectConflicts(subject string, r *resolver) []conflictRec {
	if r == nil {
		return nil
	}
	w, ok := r.winner()
	if !ok {
		return nil
	}
	// A value the operator set settles the attribute (2.0 B2). A source that
	// says otherwise is still listed with the claim, but there is nothing
	// left to decide, so no conflict is open; clearing the value hands the
	// attribute back to the sources, and a disagreement among them opens
	// one again.
	if w.obs.Source == observation.SourceManual {
		return nil
	}
	// The model is shown after the specificity guard. When the guard
	// overrode the ranked winner, that is the conflict: the value shown
	// against the value the ranking chose, whatever their sources, so an
	// operator can see the override and correct it if the longer value is
	// wrong. Otherwise a vaguer form of the shown value agrees with it and is
	// no disagreement.
	var alt scored
	if w.obs.Attribute == observation.AttrModel {
		ranked := w
		w = r.mostSpecific(ranked)
		if w.obs.Value != ranked.obs.Value {
			alt, ok = ranked, true
		} else {
			alt, ok = r.conflict(w, specificityRelated)
		}
	} else {
		alt, ok = r.conflict(w, nil)
	}
	if !ok {
		return nil
	}
	opened := w.obs.ObservedAt
	if alt.obs.ObservedAt.After(opened) {
		opened = alt.obs.ObservedAt
	}
	cntA, lastA := r.support(w.obs.Value)
	cntB, lastB := r.support(alt.obs.Value)
	return []conflictRec{{
		subject:   subject,
		attribute: string(w.obs.Attribute),
		valueA:    w.obs.Value,
		sourceA:   string(w.obs.Source),
		countA:    cntA,
		lastA:     lastA,
		valueB:    alt.obs.Value,
		sourceB:   string(alt.obs.Source),
		countB:    cntB,
		lastB:     lastB,
		openedAt:  opened,
		confA:     w.obs.Confidence,
		confB:     alt.obs.Confidence,
	}}
}

// ── small helpers ────────────────────────────────────────────────────────────

// subnetMember pairs a subnet id with its parsed network for membership tests.
type subnetMember struct {
	id  int64
	net *net.IPNet
}

// subnetForIP returns the id of the most-specific (longest-prefix) subnet that
// contains ip, if any.
func subnetForIP(ip string, members []subnetMember) (int64, bool) {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return 0, false
	}
	var bestID int64
	bestOnes := -1
	found := false
	for _, m := range members {
		if !m.net.Contains(parsed) {
			continue
		}
		ones, _ := m.net.Mask.Size()
		if ones > bestOnes {
			bestOnes, bestID, found = ones, m.id, true
		}
	}
	return bestID, found
}

// vlanKey renders an optional VLAN id as a stable map-key fragment.
func vlanKey(v *int) string {
	if v == nil {
		return "-"
	}
	return strconv.Itoa(*v)
}

func touch(first, last *time.Time, t time.Time) {
	if first.IsZero() || t.Before(*first) {
		*first = t
	}
	if t.After(*last) {
		*last = t
	}
}

func winnerValue(r *resolver) (string, bool) {
	if r == nil {
		return "", false
	}
	w, ok := r.winner()
	if !ok {
		return "", false
	}
	return w.obs.Value, true
}

// winnerScoredPref resolves the winner honoring a source-precedence rule: a
// manual annotation is still authoritative; otherwise, if a preferred source is
// set and contributed a candidate, that candidate wins regardless of confidence;
// else the normal §3.3 winner. preferred "" = no policy (identical to winner).
func winnerScoredPref(r *resolver, preferred string) (scored, bool) {
	if r == nil {
		return scored{}, false
	}
	w, ok := r.winner()
	if !ok {
		return scored{}, false
	}
	if w.obs.Source == observation.SourceManual || preferred == "" {
		return w, true
	}
	if best, have := r.bestFromSource(preferred); have {
		return best, true
	}
	return w, true
}

// winnerValuePref is winnerScoredPref returning just the value.
func winnerValuePref(r *resolver, preferred string) (string, bool) {
	s, ok := winnerScoredPref(r, preferred)
	if !ok {
		return "", false
	}
	return s.obs.Value, true
}

// sourceAsserted reports whether src is among the sources that asserted value
// for this attribute. It is the corroboration test behind the os_version guard:
// a version is only attached to an OS name its own probe also stated. A manual
// annotation counts as corroboration for any source — an operator who names the
// OS by hand has overridden the discovered name, not invalidated the version.
func sourceAsserted(r *resolver, src observation.Source, value string) bool {
	if r == nil || value == "" {
		return false
	}
	for _, c := range r.cands {
		if c.obs.Value != value {
			continue
		}
		if c.obs.Source == src || c.obs.Source == observation.SourceManual {
			return true
		}
	}
	return false
}

func winnerScored(r *resolver) (scored, bool) {
	if r == nil {
		return scored{}, false
	}
	return r.winner()
}

// hostConfidence is the figure a winning kind or OS gives the host: its
// confidence decayed with age, discounted for a randomized MAC. A value the
// operator set does not decay (2.0 B2): it is as true today as when it was
// set, so it keeps the confidence it was recorded with.
func (e *engine) hostConfidence(h *hostAcc, s scored) int {
	if s.obs.Source == observation.SourceManual {
		return clampConf(float64(s.obs.Confidence))
	}
	return clampConf(s.eff * e.randomizedFactor(h))
}

func clampConf(f float64) int {
	v := int(f + 0.5)
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// sortedKeys returns the map keys in ascending string order (deterministic).
func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// parseProtoPort parses an open_port value of the form "tcp/22" or "22"
// (proto defaults to tcp). This is the agreed encoding the M4 prober emits.
func parseProtoPort(v string) (proto string, port int, ok bool) {
	v = strings.TrimSpace(v)
	proto = "tcp"
	if i := strings.IndexByte(v, '/'); i >= 0 {
		proto = strings.ToLower(v[:i])
		v = v[i+1:]
	}
	p, err := strconv.Atoi(v)
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, false
	}
	return proto, p, true
}

// splitSwitchPort splits a switch_port value "switchName/portIdx" on the last
// slash. The M3.5 UniFi poller emits this encoding.
func splitSwitchPort(v string) (sw, port, speed string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, '|'); i >= 0 { // optional "|<mbps>" speed suffix
		speed, v = v[i+1:], v[:i]
	}
	if i := strings.LastIndexByte(v, '/'); i >= 0 {
		return v[:i], v[i+1:], speed
	}
	return v, "", speed
}
