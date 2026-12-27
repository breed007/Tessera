package exclusion

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// Store is the persistence the registry reads: the exclusions themselves, the
// entity layer (which MAC holds which address), and a place to keep the
// addresses an FQDN last resolved to.
type Store interface {
	ListExclusions(ctx context.Context) ([]entity.Exclusion, error)
	SetExclusionResolved(ctx context.Context, id int64, addrs []string, at time.Time) error
	LoadEntities(ctx context.Context) (entity.Snapshot, error)
}

// Resolver looks up a host name. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// resolveTimeout bounds one FQDN lookup. A resolver that hangs must not hold
// up a sweep; on timeout the previous addresses keep applying.
const resolveTimeout = 5 * time.Second

// Registry holds the exclusions in a form the prober can check at the moment
// of every send. Reads (Blocked, Apply) take an immutable view through an
// atomic pointer, so a check never waits on a refresh; Refresh and Load build a
// new view and swap it in.
type Registry struct {
	st       Store
	resolver Resolver
	log      *slog.Logger
	now      func() time.Time

	mu   sync.Mutex        // serializes rebuilds
	arp  map[string]string // last kernel ARP table the prober supplied (ip → mac)
	view atomic.Pointer[view]
}

// New returns a registry over st. It holds nothing until Load or Refresh runs.
func New(st Store, log *slog.Logger) *Registry {
	if log == nil {
		log = slog.Default()
	}
	r := &Registry{st: st, resolver: net.DefaultResolver, log: log, now: time.Now}
	r.view.Store(&view{})
	return r
}

// SetResolver replaces the DNS resolver (tests).
func (r *Registry) SetResolver(res Resolver) { r.resolver = res }

// SetClock replaces the clock (tests).
func (r *Registry) SetClock(now func() time.Time) { r.now = now }

// view is one compiled snapshot of the exclusions.
type view struct {
	rules []*rule
}

type rule struct {
	ex     entity.Exclusion
	prefix netip.Prefix        // ip and cidr targets
	addrs  map[netip.Addr]bool // what a mac or fqdn target resolves to now
	mac    string              // mac targets
}

// matchIP reports whether ip falls under the rule's target.
func (ru *rule) matchIP(ip netip.Addr) bool {
	switch ru.ex.Kind {
	case entity.TargetIP, entity.TargetCIDR:
		return ru.prefix.IsValid() && ru.prefix.Contains(ip)
	default:
		return ru.addrs[ip]
	}
}

// Load rebuilds the registry from the store without touching the network:
// FQDN targets use the addresses they last resolved to. The daemon calls it at
// startup and after every exclusion change, so a restart with DNS down still
// excludes what the last good resolution returned.
func (r *Registry) Load(ctx context.Context) error {
	return r.rebuild(ctx, false, nil)
}

// Refresh rebuilds the registry and resolves every FQDN target again. The
// prober calls it at the start of each sweep with the kernel's ARP table (nil
// keeps the last one), so MAC targets follow a device to its current address.
//
// A failed or empty resolution keeps the previous addresses and logs a
// warning. An exclusion never silently stops applying because DNS did.
func (r *Registry) Refresh(ctx context.Context, arp map[string]string) error {
	return r.rebuild(ctx, true, arp)
}

func (r *Registry) rebuild(ctx context.Context, resolve bool, arp map[string]string) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if arp != nil {
		r.arp = arp
	}
	rows, err := r.st.ListExclusions(ctx)
	if err != nil {
		// Keep the current view: a database hiccup must not lift exclusions.
		r.log.Warn("exclusions: reload failed, keeping the previous set", "err", err)
		return err
	}
	prev := r.view.Load()
	prevByID := make(map[int64]*rule, len(prev.rules))
	for _, ru := range prev.rules {
		prevByID[ru.ex.ID] = ru
	}

	var macIPs map[string][]netip.Addr
	needMACs := slices.ContainsFunc(rows, func(e entity.Exclusion) bool { return e.Kind == entity.TargetMAC })
	if needMACs {
		snap, err := r.st.LoadEntities(ctx)
		if err != nil {
			r.log.Warn("exclusions: could not read address bindings, MAC targets keep their previous addresses", "err", err)
		} else {
			macIPs = addressesByMAC(snap, r.arp)
		}
	}

	now := r.now()
	next := &view{rules: make([]*rule, 0, len(rows))}
	for _, e := range rows {
		ru := &rule{ex: e}
		switch e.Kind {
		case entity.TargetIP:
			if a, err := netip.ParseAddr(e.Target); err == nil {
				// A zone is dropped: 2.0.0 stored controller targets with one.
				a = a.WithZone("")
				ru.prefix = netip.PrefixFrom(a, a.BitLen())
			}
		case entity.TargetCIDR:
			if p, err := netip.ParsePrefix(e.Target); err == nil {
				ru.prefix = p.Masked()
			}
		case entity.TargetMAC:
			ru.mac = e.Target
			ru.addrs = r.macAddrs(ctx, e, prevByID[e.ID], macIPs)
		case entity.TargetFQDN:
			ru.addrs = r.fqdnAddrs(ctx, e, prevByID[e.ID], resolve && e.InEffect(now))
		}
		if (e.Kind == entity.TargetIP || e.Kind == entity.TargetCIDR) && !ru.prefix.IsValid() {
			r.log.Warn("exclusions: stored target does not parse, skipping", "id", e.ID)
		}
		next.rules = append(next.rules, ru)
	}
	r.view.Store(next)
	return nil
}

// fqdnAddrs decides an FQDN rule's addresses for this cycle.
func (r *Registry) fqdnAddrs(ctx context.Context, e entity.Exclusion, prev *rule, resolve bool) map[netip.Addr]bool {
	// The fallback, in order: what this process last resolved, then what the
	// database kept from before a restart.
	var fallback map[netip.Addr]bool
	if prev != nil && len(prev.addrs) > 0 {
		fallback = prev.addrs
	} else {
		fallback = make(map[netip.Addr]bool, len(e.Resolved))
		for _, s := range e.Resolved {
			if a, err := netip.ParseAddr(s); err == nil {
				fallback[a.Unmap()] = true
			}
		}
	}
	if !resolve {
		return fallback
	}
	lctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	got, err := r.resolver.LookupNetIP(lctx, "ip", e.Target)
	cancel()
	if err != nil || len(got) == 0 {
		if err == nil {
			err = errNoAddresses
		}
		r.log.Warn("exclusions: could not resolve an FQDN target; still excluding its previous addresses",
			"id", e.ID, "target", e.Target, "previous_addresses", len(fallback), "err", err)
		return fallback
	}
	set := make(map[netip.Addr]bool, len(got))
	strs := make([]string, 0, len(got))
	for _, a := range got {
		a = a.Unmap()
		if !set[a] {
			set[a] = true
			strs = append(strs, a.String())
		}
	}
	slices.Sort(strs)
	if err := r.st.SetExclusionResolved(ctx, e.ID, strs, r.now()); err != nil {
		r.log.Warn("exclusions: could not save resolved addresses", "id", e.ID, "err", err)
	}
	return set
}

type resolveErr string

func (e resolveErr) Error() string { return string(e) }

const errNoAddresses = resolveErr("no addresses returned")

// macAddrs decides a MAC rule's addresses: every address Tessera binds to the
// MAC now, plus the last-known set. Over-excluding is the safe direction, so
// last-known addresses stay excluded until the device is seen elsewhere: a
// device returning to an address that aged out, or whose record was
// forgotten, is not probed in the meantime. The set is persisted like an
// FQDN's last resolution, so a restart keeps it.
//
// macIPs is nil when the entity layer could not be read; the previous
// addresses then apply unchanged.
func (r *Registry) macAddrs(ctx context.Context, e entity.Exclusion, prev *rule, macIPs map[string][]netip.Addr) map[netip.Addr]bool {
	set := map[netip.Addr]bool{}
	for _, s := range e.Resolved {
		if a, err := netip.ParseAddr(s); err == nil {
			set[a.Unmap()] = true
		}
	}
	if prev != nil {
		for a := range prev.addrs {
			set[a] = true
		}
	}
	current := macIPs[e.Target]
	if macIPs == nil || len(current) == 0 {
		return set
	}
	// Seen now: the current bindings replace the last-known set, so an
	// address the device has left (and someone else may hold) is released
	// once the device turns up somewhere.
	next := toSet(current)
	if !sameSet(next, set) {
		strs := make([]string, 0, len(next))
		for a := range next {
			strs = append(strs, a.String())
		}
		slices.Sort(strs)
		if err := r.st.SetExclusionResolved(ctx, e.ID, strs, r.now()); err != nil {
			r.log.Warn("exclusions: could not save a MAC target's addresses", "id", e.ID, "err", err)
		}
	}
	return next
}

func sameSet(a, b map[netip.Addr]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// addressesByMAC maps each MAC to every address Tessera binds to it: the
// entity layer's address bindings in any state (a freed address is the one a
// returning device is most likely to take back), the addresses of the host
// that owns the interface, and the kernel ARP table.
func addressesByMAC(snap entity.Snapshot, arp map[string]string) map[string][]netip.Addr {
	out := map[string][]netip.Addr{}
	add := func(mac, ip string) {
		if mac == "" {
			return
		}
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return
		}
		a = a.Unmap()
		if !slices.Contains(out[mac], a) {
			out[mac] = append(out[mac], a)
		}
	}
	hostAddrs := map[int64][]string{}
	for _, a := range snap.Addresses {
		add(a.MAC, a.IP)
		if a.HostID != nil {
			hostAddrs[*a.HostID] = append(hostAddrs[*a.HostID], a.IP)
		}
	}
	for _, i := range snap.Interfaces {
		for _, ip := range hostAddrs[i.HostID] {
			add(i.MAC, ip)
		}
	}
	for ip, mac := range arp {
		add(mac, ip)
	}
	return out
}

func toSet(addrs []netip.Addr) map[netip.Addr]bool {
	m := make(map[netip.Addr]bool, len(addrs))
	for _, a := range addrs {
		m[a] = true
	}
	return m
}

// Blocked reports whether ip must not receive a probe now. The prober calls it
// at the point of every send.
func (r *Registry) Blocked(ip netip.Addr) bool {
	_, ok := r.ProbeExclusion(ip)
	return ok
}

// ProbeExclusion returns the exclusion that stops probing ip, if any.
func (r *Registry) ProbeExclusion(ip netip.Addr) (entity.Exclusion, bool) {
	if r == nil {
		return entity.Exclusion{}, false
	}
	ip = ip.Unmap()
	now := r.now()
	for _, ru := range r.view.Load().rules {
		if ru.ex.Reach.NoProbe() && ru.ex.InEffect(now) && ru.matchIP(ip) {
			return ru.ex, true
		}
	}
	return entity.Exclusion{}, false
}

// Addresses returns what a MAC or FQDN exclusion currently resolves to, for
// display. Nil for IP and CIDR targets.
func (r *Registry) Addresses(id int64) []string {
	if r == nil {
		return nil
	}
	for _, ru := range r.view.Load().rules {
		if ru.ex.ID != id || ru.addrs == nil {
			continue
		}
		out := make([]string, 0, len(ru.addrs))
		for a := range ru.addrs {
			out = append(out, a.String())
		}
		slices.Sort(out)
		return out
	}
	return nil
}
