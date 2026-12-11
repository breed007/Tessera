package reconcile

import (
	"sort"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/netid"
	"github.com/breed007/Tessera/internal/observation"
)

// Identity without a MAC (2.0 E4).
//
// A MAC is the primary identity and nothing here changes that: an address with
// a current owner MAC folds into that MAC's host, exactly as before. What this
// adds is an answer for the address that has no owner, which used to become a
// provisional "ip:" host and a new device every time it moved. Such an address
// is keyed on an identifier the device published itself (device_id
// observations: a UPnP UDN, a HomeKit device id, an SSH host key or a
// self-signed certificate fingerprint).
//
// The rules, all decided from the log alone so a replay is deterministic:
//
//  1. Sightings. Every device_id observation is a sighting of an identifier on
//     an address at a time. Per (identifier, address) the sightings split into
//     episodes wherever the identifier went unseen there for longer than
//     StaleAfter, the same horizon at which an address goes stale.
//
//  2. Shared. An identifier seen on two addresses at once identifies nothing.
//     "At once" means two episodes, on different addresses, that overlap once
//     each is widened by coWindow. A device that moves is seen on the old
//     address and then the new one, never both, so it keeps its identity; a
//     cloned VM answers on both every sweep, so its copied host key is shared
//     from the sweep that sees both. An identifier also identifies nothing when
//     it was seen while two different MACs held its addresses. Shared is
//     permanent: a value that has been on two devices can never again prove
//     which one it means. Log compaction deletes the repeated sightings that
//     showed the overlap, so a rebuild records a device_id_shared mark for
//     each identifier it finds shared, and the mark keeps it shared.
//
//  3. Same device. Two identifiers seen on one address at once belong to one
//     device, and are joined, so a device that sometimes misses one probe keeps
//     one key. A medium identifier (host key, certificate) never joins two
//     groups that each already hold a different high one (UDN, HomeKit id):
//     the weaker evidence does not overrule the stronger.
//
//  4. Anchor. A group whose identifier was seen on an address while a MAC held
//     it is that MAC's device. Its addresses with no owner fold into the MAC
//     host, which is how a host that later gains a MAC is re-keyed to it. A
//     group anchored to two MACs is ambiguous and keys nothing.
//
//  5. Key. An address with no owner takes the key of the group of the
//     strongest identifier seen in its most recent pass: the group's anchor
//     MAC, or the group's strongest identifier (kind precedence, then lexical
//     order). Failing that it stays "ip:". An identifier stops claiming an
//     address once another device answers there: something answered a probe
//     on it after the identifier's last sighting, and the identifier has
//     since been seen on another address; or a confident source now names
//     the address with a name no source gave it while the identifier was
//     there (sameName: a domain is no rename, nor an mDNS "-N" suffix on a
//     name seen during the claim); or the
//     address has answered for claimCeiling (a week) without presenting it
//     (claimEnded). StaleAfter alone ends no claim: a device that keeps
//     answering but stops presenting its identifier for a day or two (a
//     probe that is off, filtered or failing) is still the same device, and
//     splitting it off as a new host after StaleAfter was wrong (2.0 B1).
//
// Annotations and merges follow the key. An annotation made on an identifier
// key is recorded against that key (a "host" subject), and an operator merge
// can name one; both are resolved through alias, so when the key changes (the
// host gained a stronger identifier or a MAC) they land on the new key. An
// "ip:" key named by an older merge follows its address's identity in the same
// way.

// coWindow is how close two sightings must be to count as "at once". One pass
// over a host puts every probe within seconds of the next, and the shortest
// sweep interval is minutes, so ten minutes separates "the same pass" from "the
// next one" with room on both sides. An on-demand rescan inside the window of
// a sweep, right after a device moved, is the one case it misreads, and it
// misreads it safely (shared: no link, never a wrong one).
const coWindow = 10 * time.Minute

type episode struct{ first, last time.Time }

func (a episode) overlaps(b episode, slack time.Duration) bool {
	return !a.first.After(b.last.Add(slack)) && !b.first.After(a.last.Add(slack))
}

type idGroup struct {
	key       string
	anchor    string // owner MAC, if anchored
	ambiguous bool
}

// identities is the engine's identifier state: sightings from pass 1, and the
// resolution computed between the passes.
type identities struct {
	sightings map[string]map[string][]time.Time // id -> ip -> times
	episodes  map[string]map[string][]episode   // id -> ip -> episodes, time-ordered
	shared    map[string]bool
	parent    map[string]string     // union-find over unshared ids
	highs     map[string][]string   // root -> distinct high-tier ids in the group
	groups    map[string]*idGroup   // root -> group
	ipLatest  map[string][]string   // ip -> ids that still claim the address (rule 5)
	ipGroup   map[string]*idGroup   // ip -> group keying the address (no-owner or anchored)
	answered  map[string]time.Time  // ip -> latest time something answered a probe there
	marked    map[string]bool       // ids a previous rebuild recorded as shared
	names     map[string][]nameSeen // ip -> confident hostnames seen there (claimEnded)
}

func newIdentities() *identities {
	return &identities{
		sightings: map[string]map[string][]time.Time{},
		episodes:  map[string]map[string][]episode{},
		shared:    map[string]bool{},
		parent:    map[string]string{},
		highs:     map[string][]string{},
		groups:    map[string]*idGroup{},
		ipLatest:  map[string][]string{},
		ipGroup:   map[string]*idGroup{},
		answered:  map[string]time.Time{},
		marked:    map[string]bool{},
		names:     map[string][]nameSeen{},
	}
}

// observeIdentity records, in pass 1, an identifier sighting, an address
// answering a probe, or a shared mark kept from an earlier rebuild.
func (e *engine) observeIdentity(obs observation.Observation) {
	if obs.Attribute == observation.AttrDeviceIDShared {
		if obs.SubjectType == observation.SubjectHost {
			if id, err := observation.NormalizeDeviceID(obs.Subject); err == nil {
				e.ids.marked[id] = true
			}
		}
		return
	}
	name := obs.Attribute == observation.AttrHostname && obs.Confidence >= observation.ConfidentBand
	if obs.Attribute != observation.AttrDeviceID && obs.Attribute != observation.AttrLiveness && !name {
		return
	}
	if obs.SubjectType != observation.SubjectIPv4 && obs.SubjectType != observation.SubjectIPv6 {
		return
	}
	ip, _, err := netid.NormalizeIP(obs.Subject)
	if err != nil {
		return
	}
	if name {
		if v := strings.ToLower(strings.TrimSpace(obs.Value)); v != "" {
			e.ids.names[ip] = append(e.ids.names[ip], nameSeen{obs.ObservedAt, v})
		}
		return
	}
	if obs.Attribute == observation.AttrLiveness {
		if obs.ObservedAt.After(e.ids.answered[ip]) {
			e.ids.answered[ip] = obs.ObservedAt
		}
		return
	}
	id, err := observation.NormalizeDeviceID(obs.Value)
	if err != nil {
		return
	}
	e.cov.identifier(id, obs.ObservedAt)
	byIP := e.ids.sightings[id]
	if byIP == nil {
		byIP = map[string][]time.Time{}
		e.ids.sightings[id] = byIP
	}
	byIP[ip] = append(byIP[ip], obs.ObservedAt)
}

// resolveIdentities runs between the passes, once ownership is known.
func (e *engine) resolveIdentities() {
	ids := e.ids
	gap := e.params.StaleAfter

	// 0. A current honeypot (2.0 E3) keeps its own ip-keyed host. What it
	// presents is bait, often the gateway's own host key or certificate, so
	// its sightings neither key it, link it, nor make an identifier shared.
	for id, byIP := range ids.sightings {
		for ip := range byIP {
			if e.isDecoy(ip) {
				delete(byIP, ip)
			}
		}
		if len(byIP) == 0 {
			delete(ids.sightings, id)
		}
	}

	// 1. Episodes.
	for _, id := range sortedKeys(ids.sightings) {
		byIP := ids.sightings[id]
		eps := map[string][]episode{}
		for ip, ts := range byIP {
			sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
			cur := episode{ts[0], ts[0]}
			for _, t := range ts[1:] {
				if t.Sub(cur.last) > gap {
					eps[ip] = append(eps[ip], cur)
					cur = episode{t, t}
					continue
				}
				cur.last = t
			}
			eps[ip] = append(eps[ip], cur)
		}
		ids.episodes[id] = eps
	}

	// 2. Shared: on two addresses at once, or under two MACs.
	for id, eps := range ids.episodes {
		ips := sortedKeys(eps)
		owners := map[string]bool{}
		for i, a := range ips {
			if owner, ok := e.anchorFor(a, eps[a]); ok {
				owners[owner] = true
			}
			for _, b := range ips[i+1:] {
				if anyOverlap(eps[a], eps[b], coWindow) {
					ids.shared[id] = true
				}
			}
		}
		if len(owners) > 1 {
			ids.shared[id] = true
		}
	}
	// Compaction deletes the repeated sightings that proved an overlap, so a
	// rebuild records each identifier it finds shared (Reconciler.Rebuild),
	// and the mark keeps it shared once the evidence is gone.
	for id := range ids.marked {
		ids.shared[id] = true
	}

	// 3. Same device: unshared ids seen together on one address. Pairs of two
	// high ids are joined first, so the guard against medium links sees every
	// high-high join that the evidence supports, whatever the map order.
	type pair struct{ a, b string }
	var strong, weak []pair
	byIP := map[string][]string{}
	for id, eps := range ids.episodes {
		if ids.shared[id] {
			continue
		}
		ids.parent[id] = id
		if observation.DeviceIDHigh(id) {
			ids.highs[id] = []string{id}
		}
		for ip := range eps {
			byIP[ip] = append(byIP[ip], id)
		}
	}
	for _, ip := range sortedKeys(byIP) {
		list := byIP[ip]
		sort.Strings(list)
		for i, a := range list {
			for _, b := range list[i+1:] {
				if !anyOverlap(ids.episodes[a][ip], ids.episodes[b][ip], coWindow) {
					continue
				}
				if observation.DeviceIDHigh(a) && observation.DeviceIDHigh(b) {
					strong = append(strong, pair{a, b})
				} else {
					weak = append(weak, pair{a, b})
				}
			}
		}
	}
	for _, p := range strong {
		ids.union(p.a, p.b, true)
	}
	for _, p := range weak {
		ids.union(p.a, p.b, false)
	}

	// 4. Groups: key and anchor.
	for _, id := range sortedKeys(ids.parent) {
		root := ids.find(id)
		g := ids.groups[root]
		if g == nil {
			g = &idGroup{}
			ids.groups[root] = g
		}
		if g.key == "" || betterID(id, g.key) {
			g.key = id
		}
		for ip, eps := range ids.episodes[id] {
			owner, ok := e.anchorFor(ip, eps)
			if !ok {
				continue
			}
			if g.anchor != "" && g.anchor != owner {
				g.ambiguous = true
			}
			if g.anchor == "" || owner < g.anchor {
				g.anchor = owner
			}
		}
	}

	// 5. Each address's most recent pass, and the group that keys it.
	newest := map[string]time.Time{}
	for _, byIP := range ids.sightings {
		for ip, ts := range byIP {
			if last := ts[len(ts)-1]; last.After(newest[ip]) {
				newest[ip] = last
			}
		}
	}
	for _, id := range sortedKeys(ids.sightings) {
		for ip, ts := range ids.sightings[id] {
			last := ts[len(ts)-1]
			if last.Before(newest[ip].Add(-coWindow)) {
				continue
			}
			if ids.claimEnded(id, ip, last) {
				continue
			}
			ids.ipLatest[ip] = append(ids.ipLatest[ip], id)
		}
	}
	// The address takes the group of the strongest identifier it presented,
	// not the group with the best key: when a medium link was refused, the
	// address's own UDN must decide which device it is.
	for ip, latest := range ids.ipLatest {
		best := ""
		for _, id := range latest {
			if ids.groupOf(id) != nil && (best == "" || betterID(id, best)) {
				best = id
			}
		}
		if best != "" {
			ids.ipGroup[ip] = ids.groupOf(best)
		}
	}
}

// claimEnded reports whether something other than the identifier's device
// answers on ip now. The identifier was last seen there at last; an answer on
// the address after that (beyond the same pass) is someone else's when the
// identifier has since been seen on another address: its device moved. A
// device that stays put keeps the address however long it goes without
// presenting the identifier; one that moves keeps its old address as history
// until another device answers on it. (Another device that presents an
// identifier of its own takes the address through the newest-pass rule in
// resolveIdentities, not here.)
//
// Two more signs end a claim (2.0 B1), so a device that leaves for good does
// not keep the address, and absorb the next device's facts, forever:
//
//   - A different name. A confident source named the address while the
//     identifier was presented there, and names it something else since:
//     a name no source gave during the claim (sameName).
//   - claimCeiling. Something has answered on the address for that long
//     without presenting the identifier once.
func (ids *identities) claimEnded(id, ip string, last time.Time) bool {
	answered := ids.answered[ip]
	if !answered.After(last.Add(coWindow)) {
		return false
	}
	if answered.Sub(last) > claimCeiling {
		return true
	}
	for other, ts := range ids.sightings[id] {
		if other != ip && ts[len(ts)-1].After(last) {
			return true
		}
	}
	return ids.renamed(id, ip, last)
}

// claimCeiling is how long an address can answer without presenting the
// identifier that claims it before the claim ends. A device whose identifier
// probe fails for a day or two (2.0 B1 item 5) keeps its host; a week of
// silence from the identifier while the address answers is another device,
// or one that no longer identifies itself, and either way the address is
// keyed as any address with no identifier is.
const claimCeiling = 7 * 24 * time.Hour

// renamed reports whether a confident source named ip during the
// identifier's claim and has named it something else since.
func (ids *identities) renamed(id, ip string, last time.Time) bool {
	names := ids.names[ip]
	if len(names) == 0 {
		return false
	}
	first := ids.sightings[id][ip][0]
	during := map[string]bool{}
	var latest nameSeen
	for _, n := range names {
		if !n.at.Before(first.Add(-coWindow)) && !n.at.After(last.Add(coWindow)) {
			during[firstLabel(n.name)] = true
		}
		if n.at.After(last.Add(coWindow)) && n.at.After(latest.at) {
			latest = n
		}
	}
	return len(during) > 0 && latest.name != "" && !sameName(during, latest.name)
}

// sameName reports whether name is one of the names in during, the first
// labels given while the claim was active (2.0 B2). Only the first label is
// compared, so "nas", "nas.lan" and an FQDN agree. A trailing "-N" is
// ignored only when the name without it was itself seen during the claim:
// that is an mDNS conflict rename ("printer" to "printer-2"). A sibling
// ("node-1" to "node-2") is another device.
func sameName(during map[string]bool, name string) bool {
	label := firstLabel(name)
	if during[label] {
		return true
	}
	base, ok := withoutCounter(label)
	return ok && during[base]
}

// firstLabel is the first DNS label of a hostname, without a trailing dot.
func firstLabel(name string) string {
	label, _, _ := strings.Cut(strings.TrimSuffix(name, "."), ".")
	return label
}

// withoutCounter strips a trailing "-N" (digits only) from a label.
func withoutCounter(label string) (string, bool) {
	i := strings.LastIndexByte(label, '-')
	if i <= 0 || i == len(label)-1 || strings.Trim(label[i+1:], "0123456789") != "" {
		return label, false
	}
	return label[:i], true
}

// nameSeen is a confident hostname observed on an address.
type nameSeen struct {
	at   time.Time
	name string
}

// anchorFor returns the MAC that held ip while the identifier was seen there:
// the address's current owner, provided that owner's bindings for it overlap
// one of the episodes. An owner that took the address only after the
// identifier stopped answering on it is a different device.
func (e *engine) anchorFor(ip string, eps []episode) (string, bool) {
	owner, ok := e.currentOwner(ip)
	if !ok {
		return "", false
	}
	var span episode
	have := false
	for _, c := range e.ownerCand[ip].cands {
		if c.obs.Subject != owner {
			continue
		}
		t := c.obs.ObservedAt
		if !have {
			span, have = episode{t, t}, true
			continue
		}
		if t.Before(span.first) {
			span.first = t
		}
		if t.After(span.last) {
			span.last = t
		}
	}
	if !have {
		return "", false
	}
	for _, ep := range eps {
		if ep.overlaps(span, coWindow) {
			return owner, true
		}
	}
	return "", false
}

func anyOverlap(a, b []episode, slack time.Duration) bool {
	for _, x := range a {
		for _, y := range b {
			if x.overlaps(y, slack) {
				return true
			}
		}
	}
	return false
}

// betterID orders identifiers by kind precedence, then lexically, so a group's
// key does not depend on map order. "mac:" (an anchor) outranks every kind.
func betterID(a, b string) bool {
	ra, rb := idRank(a), idRank(b)
	if ra != rb {
		return ra < rb
	}
	return a < b
}

func idRank(k string) int {
	if strings.HasPrefix(k, "mac:") {
		return -1
	}
	if r, ok := observation.DeviceIDRank(k); ok {
		return r
	}
	return 1 << 10
}

func (ids *identities) find(id string) string {
	for ids.parent[id] != id {
		ids.parent[id] = ids.parent[ids.parent[id]]
		id = ids.parent[id]
	}
	return id
}

// union joins the groups of a and b. A medium link is refused when both
// groups already hold high ids and they differ.
func (ids *identities) union(a, b string, strong bool) {
	ra, rb := ids.find(a), ids.find(b)
	if ra == rb {
		return
	}
	ha, hb := ids.highs[ra], ids.highs[rb]
	if !strong && len(ha) > 0 && len(hb) > 0 {
		return
	}
	if rb < ra {
		ra, rb = rb, ra
		ha, hb = hb, ha
	}
	ids.parent[rb] = ra
	if len(hb) > 0 {
		ids.highs[ra] = append(ha, hb...)
	}
	delete(ids.highs, rb)
}

// groupOf returns the usable group an identifier belongs to, or nil when it is
// shared, ambiguous or unknown.
func (ids *identities) groupOf(id string) *idGroup {
	if ids.shared[id] {
		return nil
	}
	if _, ok := ids.parent[id]; !ok {
		return nil
	}
	g := ids.groups[ids.find(id)]
	if g == nil || g.ambiguous {
		return nil
	}
	return g
}

// groupKey is the key a group gives its hosts: the anchor MAC when it has
// one, otherwise its strongest identifier.
func (g *idGroup) groupKey() string {
	if g.anchor != "" {
		return "mac:" + g.anchor
	}
	return g.key
}

// ipIdentityKey is the key of an address with no owner MAC, if its device
// published a usable identifier.
func (e *engine) ipIdentityKey(ip string) (string, bool) {
	g := e.ids.ipGroup[ip]
	if g == nil {
		return "", false
	}
	return g.groupKey(), true
}

// alias resolves a key named by an annotation or a merge to the key the host
// carries now. It returns several keys only for a shared identifier: the link
// it made is undone, and an annotation made on the linked host is kept on
// every host it was split into, where the operator can see and correct it,
// rather than dropped.
func (e *engine) alias(key string) []string {
	if v, ok := strings.CutPrefix(key, "ip:"); ok {
		ip, _, err := netid.NormalizeIP(v)
		if err != nil {
			return []string{key}
		}
		if owner, ok := e.currentOwner(ip); ok {
			// The address belongs to a MAC now. An old "ip:" key follows it only
			// when the device's own identifier proves it is the same device.
			if g := e.ids.ipGroup[ip]; g != nil && g.anchor == owner {
				return []string{"mac:" + owner}
			}
			return []string{key}
		}
		if k, ok := e.ipIdentityKey(ip); ok {
			return []string{k}
		}
		return []string{"ip:" + ip}
	}
	if !observation.IsDeviceIDKey(key) {
		return []string{key}
	}
	id, _ := observation.NormalizeDeviceID(key)
	if g := e.ids.groupOf(id); g != nil {
		return []string{g.groupKey()}
	}
	if _, seen := e.ids.sightings[id]; !seen {
		return []string{id}
	}
	// Shared or ambiguous: the hosts its most recent sightings belong to.
	var out []string
	seen := map[string]bool{}
	for _, ip := range sortedKeys(e.ids.sightings[id]) {
		if !containsString(e.ids.ipLatest[ip], id) {
			continue
		}
		k := e.ipKey(ip)
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

// translateMerges re-expresses the operator's merge links in current keys.
// A link whose side no longer names one host (a shared identifier) has no
// effect until the operator merges again; the stored link is not touched.
func (e *engine) translateMerges(raw map[string]string) {
	out := make(map[string]string, len(raw))
	for _, sec := range sortedKeys(raw) {
		s, p := e.alias(sec), e.alias(raw[sec])
		if len(s) != 1 || len(p) != 1 || s[0] == p[0] {
			continue
		}
		out[s[0]] = p[0]
	}
	e.merges = out
}

// ipKey is the uncanonicalized key of an address: its owner MAC, its device's
// identity, or the provisional "ip:" key.
func (e *engine) ipKey(ip string) string {
	if mac, ok := e.currentOwner(ip); ok {
		return "mac:" + mac
	}
	if k, ok := e.ipIdentityKey(ip); ok {
		return k
	}
	return "ip:" + ip
}

// hostDeviceIDs maps each host key to the identifiers that resolve to it now,
// sorted: every unshared identifier in a usable group, under the group's key
// after the operator's merges. A shared or ambiguous identifier belongs to no
// host, and an identifier seen only on an address another device has since
// taken belongs to the device it describes, not to the address's new owner.
func (e *engine) hostDeviceIDs() map[string][]string {
	out := map[string][]string{}
	for _, id := range sortedKeys(e.ids.parent) {
		g := e.ids.groupOf(id)
		if g == nil {
			continue
		}
		k := e.canonical(g.groupKey())
		if _, ok := e.hosts[k]; ok {
			out[k] = append(out[k], id)
		}
	}
	return out
}

// sharedIDs lists the identifiers that are shared, sorted.
func (e *engine) sharedIDs() []string {
	return sortedKeys(e.ids.shared)
}

// unmarkedShared lists the shared identifiers the log does not yet carry a
// mark for, sorted.
func (e *engine) unmarkedShared() []string {
	var out []string
	for _, id := range sortedKeys(e.ids.shared) {
		if !e.ids.marked[id] {
			out = append(out, id)
		}
	}
	return out
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
