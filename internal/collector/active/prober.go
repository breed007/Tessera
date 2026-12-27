package active

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/collector/passive"
	"github.com/breed007/Tessera/internal/observation"
)

// Config configures the active prober. Subnets are mandatory and explicit
// (§4.2: never unscoped) — the caller (config validation) guarantees this. The
// technique flags (TCP/Banners/RDNS/ARPTable/SNMP/TCPBehavioral/ThoroughWake)
// come from the Discovery settings; they default ON when constructed via
// buildCollectors. A zero-value Config (used in tests) is normalized in
// NewProber so the classic ICMP+TCP+banner+rDNS+ARP sweep still runs.
type Config struct {
	Subnets         []string
	TCPPorts        []int
	UDPPorts        []int
	ICMP            bool
	TCP             bool
	UDP             bool // scan the listed UDP ports
	Banners         bool
	ReverseDNS      bool
	ARPTable        bool
	SNMP            bool     // gate SNMP independently of the community being set
	SNMPCommunities []string // tried in order; empty → SNMP disabled
	MDNS            bool     // unicast mDNS query for service types / model=
	Media           bool     // AirPlay/Cast HTTP identity probes
	NTLM            bool     // NTLMSSP challenge on SMB/RDP → Windows build + names
	Proxmox         bool     // unauthenticated Proxmox VE login page → identity + version
	ESPHome         bool     // ESPHome /events → device title + entity set
	Identity        bool     // SSH host key, self-signed TLS leaf, UPnP UDN → identity without a MAC (E4)
	TCPBehavioral   bool     // closed-port timing fingerprint
	ThoroughWake    bool     // extra wake pass for power-saving devices
	MaxProbesPerSec int
	CycleInterval   time.Duration
	Interface       string // egress interface override; empty → default-route interface

	// Guard refuses excluded destinations at the point of send (2.0 E2). Nil
	// excludes nothing. When it also implements Refresher, it is refreshed at
	// the start of every sweep and rescan.
	Guard Guard

	// StartGate, when set, holds the first sweep until it is closed or
	// StartGateTimeout passes (2.0 E3). The app closes it after the
	// controller's first poll, so a controller-declared honeypot is excluded
	// before any packet goes out. The bound keeps an unreachable controller
	// from stopping discovery; the honeypot exclusions it declared on earlier
	// runs are stored and apply regardless.
	StartGate        <-chan struct{}
	StartGateTimeout time.Duration

	// techniquesSet marks that the caller explicitly populated the technique
	// flags (buildCollectors does). When false, NewProber turns the classic set
	// on so existing zero-value callers keep working.
	techniquesSet bool
}

// WithTechniques returns cfg with the technique flags taken as authoritative
// (buildCollectors uses this so a deselected technique stays off).
func (c Config) WithTechniques() Config { c.techniquesSet = true; return c }

// Prober implements collector.Collector: it sweeps the configured scope on a
// cycle, gently and rate-limited, emitting liveness/binding/service observations.
type Prober struct {
	subnets         []string
	ports           []int
	udpPorts        []int
	icmpEnabled     bool
	tcpEnabled      bool
	udpEnabled      bool
	bannersOn       bool
	rdnsOn          bool
	arpTableOn      bool
	snmpOn          bool
	mdnsOn          bool
	mediaOn         bool
	ntlmOn          bool
	proxmoxOn       bool
	esphomeOn       bool
	identityOn      bool
	tcpBehavior     bool
	thoroughWake    bool
	snmpCommunities []string
	mediaClient     *http.Client
	pveClient       *http.Client // accepts Proxmox's default self-signed certificate
	esphomeClient   *http.Client // no timeout of its own: /events never closes, so the context bounds it
	limiter         *limiter
	cycleInterval   time.Duration
	concurrency     int
	log             *slog.Logger

	interfaceName string     // egress interface override; empty → default-route
	sourceIP      netip.Addr // resolved at Run; zero = OS default routing

	guard Guard   // no-probe exclusions; nil excludes nothing
	send  *sender // the only path to the wire; checks guard on every send

	startGate        <-chan struct{} // holds the first sweep; see Config.StartGate
	startGateTimeout time.Duration

	connectTimeout, bannerTimeout, icmpTimeout, snmpTimeout, udpTimeout, mdnsTimeout time.Duration
	identityTimeout                                                                  time.Duration

	pinger      *icmpPinger
	icmpLogOnce sync.Once // which ICMP mode is in use is logged once per prober

	cycle    collector.CycleObserver // receives each sweep's live-host count (2.0 E6)
	icmpMode atomic.Value            // an ICMP* mode string; see ICMP
}

// ICMP modes, as ICMP reports them.
const (
	ICMPOff         = "off"         // turned off in discovery settings
	ICMPNotStarted  = "not_started" // the prober has not opened its socket yet
	ICMPDatagram    = "datagram"    // unprivileged datagram ICMP
	ICMPRaw         = "raw"         // raw socket fallback under CAP_NET_RAW
	ICMPUnavailable = "unavailable" // neither socket could be opened
)

// ICMP reports which ICMP mode the scheduled sweep uses.
func (p *Prober) ICMP() string {
	if !p.icmpEnabled {
		return ICMPOff
	}
	if m, _ := p.icmpMode.Load().(string); m != "" {
		return m
	}
	return ICMPNotStarted
}

// SetCycleObserver installs the receiver of each completed sweep's live-host
// count (collector.CycleReporter). Call before Run.
func (p *Prober) SetCycleObserver(fn collector.CycleObserver) { p.cycle = fn }

// openPinger opens the ICMP socket and logs, once, which kind is in use or that
// none is. Later failures go to debug so a long-running daemon does not repeat
// itself on every rescan.
func (p *Prober) openPinger(where string) *icmpPinger {
	pinger, err := newICMPPinger(p.sourceIP)
	logged := false
	p.icmpLogOnce.Do(func() {
		logged = true
		if err != nil {
			p.log.Warn("ICMP: unavailable, relying on TCP-connect liveness", "err", err)
		} else {
			p.log.Info("ICMP: " + pinger.mode.String())
		}
	})
	if err != nil {
		if !logged {
			p.log.Debug(where+": ICMP unavailable", "err", err)
		}
		return nil
	}
	return pinger
}

// NewProber builds a prober from config with gentle defaults.
func NewProber(cfg Config, log *slog.Logger) *Prober {
	if log == nil {
		log = slog.Default()
	}
	cycle := cfg.CycleInterval
	if cycle <= 0 {
		cycle = 15 * time.Minute
	}
	// Back-compat: a zero-value Config (tests) didn't set the technique flags.
	// Default the classic sweep on so those callers behave as before.
	if !cfg.techniquesSet {
		cfg.TCP, cfg.UDP, cfg.Banners, cfg.ReverseDNS, cfg.ARPTable, cfg.SNMP = true, true, true, true, true, true
	}
	send := newSender(cfg.Guard)
	return &Prober{
		guard:            cfg.Guard,
		send:             send,
		startGate:        cfg.StartGate,
		startGateTimeout: cfg.StartGateTimeout,
		subnets:          cfg.Subnets,
		ports:            cfg.TCPPorts,
		udpPorts:         cfg.UDPPorts,
		icmpEnabled:      cfg.ICMP,
		tcpEnabled:       cfg.TCP,
		udpEnabled:       cfg.UDP,
		bannersOn:        cfg.Banners,
		rdnsOn:           cfg.ReverseDNS,
		arpTableOn:       cfg.ARPTable,
		snmpOn:           cfg.SNMP,
		mdnsOn:           cfg.MDNS,
		mediaOn:          cfg.Media,
		ntlmOn:           cfg.NTLM,
		proxmoxOn:        cfg.Proxmox,
		esphomeOn:        cfg.ESPHome,
		identityOn:       cfg.Identity,
		tcpBehavior:      cfg.TCPBehavioral,
		thoroughWake:     cfg.ThoroughWake,
		snmpCommunities:  cfg.SNMPCommunities,
		mediaClient:      send.httpClient(3*time.Second, false),
		pveClient:        send.httpClient(4*time.Second, true),
		esphomeClient:    send.httpClient(0, false),
		limiter:          newLimiter(cfg.MaxProbesPerSec),
		cycleInterval:    cycle,
		concurrency:      32,
		interfaceName:    cfg.Interface,
		log:              log,
		connectTimeout:   2 * time.Second,
		bannerTimeout:    1500 * time.Millisecond,
		icmpTimeout:      time.Second,
		snmpTimeout:      1500 * time.Millisecond,
		udpTimeout:       2 * time.Second,
		mdnsTimeout:      1500 * time.Millisecond,
		identityTimeout:  4 * time.Second,
	}
}

func (p *Prober) Name() string { return "active" }

// Run sweeps the scope immediately, then once per cycle, until ctx is canceled.
func (p *Prober) Run(ctx context.Context, sink *observation.Sink) error {
	if len(p.subnets) == 0 {
		return nil
	}

	// Pin egress to the management interface so probes never originate from a
	// capture/SPAN NIC (§4.1). On failure we fall back to OS default routing.
	if src, desc, err := resolveSourceIP(p.interfaceName); err != nil {
		p.log.Warn("active prober: could not bind egress interface, using OS default routing", "err", err)
	} else {
		p.sourceIP = src
		p.send.localIP = src
		p.log.Info("active prober: egress bound", "interface", desc, "source_ip", src.String())
	}

	if p.icmpEnabled {
		if pinger := p.openPinger("active prober"); pinger != nil {
			p.pinger = pinger
			defer pinger.Close()
			if pinger.mode == icmpRaw {
				p.icmpMode.Store(ICMPRaw)
			} else {
				p.icmpMode.Store(ICMPDatagram)
			}
		} else {
			p.icmpMode.Store(ICMPUnavailable)
		}
	}

	if !p.waitStartGate(ctx) {
		return nil
	}
	p.sweep(ctx, sink)
	ticker := time.NewTicker(p.cycleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			p.sweep(ctx, sink)
		}
	}
}

// waitStartGate holds the first sweep until the start gate closes or its
// timeout passes. It returns false only when ctx ends first.
func (p *Prober) waitStartGate(ctx context.Context) bool {
	if p.startGate == nil {
		return true
	}
	timeout := p.startGateTimeout
	if timeout <= 0 {
		timeout = DefaultStartGateTimeout
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-p.startGate:
		p.log.Info("active prober: controller exclusions synced; starting the first sweep")
	case <-t.C:
		p.log.Warn("active prober: controller did not answer in time; sweeping with the stored exclusions, including any honeypots it declared before",
			"waited", timeout)
	case <-ctx.Done():
		return false
	}
	return true
}

// DefaultStartGateTimeout bounds the wait for the controller's first poll. A
// poll is a handful of HTTPS GETs with a 30-second client timeout each; 90
// seconds covers a slow login and the honeypot read without holding discovery
// hostage to a controller that is down.
const DefaultStartGateTimeout = 90 * time.Second

// sweep probes every target in scope with bounded concurrency, then harvests the
// kernel ARP cache for the L2 bindings the probing populated.
func (p *Prober) sweep(ctx context.Context, sink *observation.Sink) {
	targets, skipped, err := enumerateTargets(p.subnets)
	if err != nil {
		p.log.Error("active prober: bad scope", "err", err)
		return
	}
	for _, s := range skipped {
		p.log.Warn("active prober: subnet skipped", "detail", s)
	}
	p.refreshGuard(ctx)
	targets, excluded := p.withoutExcluded(targets)
	p.log.Info("active sweep starting", "targets", len(targets), "excluded", excluded)

	live, probed := p.probeTargets(ctx, targets, sink)

	// Thorough Wake (opt-in, default ON): aggressively power-saving devices
	// (wired cameras, thermostats, smart plugs, TVs, sleeping phones) often miss
	// the first sweep. Pause briefly, then re-ping every target — the goal is to
	// populate the kernel neighbor table — and harvest ARP again. Trades a little
	// scan time for materially better coverage on mixed networks.
	if p.thoroughWake && p.pinger != nil && ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
			p.log.Info("active sweep: thorough-wake pass", "targets", len(targets))
			p.wakePass(ctx, targets)
			if p.arpTableOn {
				p.harvestARP(ctx, targets, sink)
			}
		}
	}

	refused := p.send.refused.Swap(0)
	if ctx.Err() != nil {
		// Shutdown cut the sweep short. Its live count covers only the
		// addresses probed so far, so it is not reported as complete and is
		// not a cycle: a partial count would read as a collapse on the next
		// start. What it did see is still a real sighting.
		p.log.Info("active sweep canceled before it finished", "targets", len(targets), "probed", probed, "live_so_far", live, "refused_mid_sweep", refused)
		return
	}
	p.log.Info("active sweep complete", "targets", len(targets), "live", live, "refused_mid_sweep", refused)
	if p.cycle != nil {
		p.cycle(p.Name(), collector.Cycle{Devices: live})
	}
}

// wakePass sends one echo request to every target, for the thorough-wake
// pass. The echoes go out at the probe rate, as before; what changed (2.0 B1)
// is that the wait for each reply overlaps the next sends, up to the sweep's
// concurrency. One at a time, every address that does not answer held the
// pass for the full ICMP timeout: on the QA network, 761 addresses in three
// /24s took over eleven minutes, almost all of it waiting on empty addresses.
// Each target still gets exactly one echo, and the sender checks the
// exclusions before each one.
func (p *Prober) wakePass(ctx context.Context, targets []netip.Addr) {
	sem := make(chan struct{}, max(p.concurrency, 1))
	var wg sync.WaitGroup
	for _, ip := range targets {
		if ctx.Err() != nil || p.limiter.wait(ctx) != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(ip netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			_, _ = p.pinger.ping(ctx, p.send, ip, p.icmpTimeout)
		}(ip)
	}
	wg.Wait()
}

// refreshGuard re-resolves MAC and FQDN exclusions before a sweep or rescan.
// On failure the guard keeps what it had, so this only ever logs.
func (p *Prober) refreshGuard(ctx context.Context) {
	r, ok := p.guard.(Refresher)
	if !ok {
		return
	}
	if err := r.Refresh(ctx, arpTable()); err != nil && ctx.Err() == nil {
		p.log.Warn("active prober: exclusion refresh failed, using the previous set", "err", err)
	}
}

// withoutExcluded drops excluded addresses up front so they cost no goroutine
// or rate-limit token. This is an optimization, not the safeguard: the sender
// checks again at every send, which is what catches an exclusion added
// mid-sweep.
func (p *Prober) withoutExcluded(targets []netip.Addr) ([]netip.Addr, int) {
	if p.guard == nil {
		return targets, 0
	}
	out := make([]netip.Addr, 0, len(targets))
	for _, t := range targets {
		if !p.guard.Blocked(t) {
			out = append(out, t)
		}
	}
	return out, len(targets) - len(out)
}

// probeTargets probes every address with bounded concurrency, then harvests the
// kernel ARP cache for the L2 bindings the probing populated. Shared by the
// scheduled sweep and the on-demand ProbeOnce. It returns how many targets
// answered and how many were probed, which is fewer than len(targets) only
// when ctx ended first.
func (p *Prober) probeTargets(ctx context.Context, targets []netip.Addr, sink *observation.Sink) (live, probed int) {
	sem := make(chan struct{}, p.concurrency)
	var wg sync.WaitGroup
	var answered atomic.Int64
	for _, ip := range targets {
		if ctx.Err() != nil {
			break
		}
		probed++
		sem <- struct{}{}
		wg.Add(1)
		go func(ip netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					p.log.Error("active probe panicked (recovered)", "ip", ip.String(), "panic", r)
				}
			}()
			if p.probeHost(ctx, ip, sink) {
				answered.Add(1)
			}
		}(ip)
	}
	wg.Wait()

	if p.arpTableOn {
		p.harvestARP(ctx, targets, sink)
	}
	return int(answered.Load()), probed
}

// ProbeOnce probes an explicit set of addresses a single time — the engine
// behind the UI "Rescan" action. It sets up and tears down its own egress
// binding + ICMP socket, so it works whether or not the scheduled sweep is
// running, and it ignores the configured scope (the targets are passed in). Best
// called on a Prober built just for this probe; it shares the same gentleness
// (rate limiter, bounded concurrency, SPAN-safe egress) as the scheduled sweep.
func (p *Prober) ProbeOnce(ctx context.Context, targets []netip.Addr, sink *observation.Sink) {
	if len(targets) == 0 {
		return
	}
	if src, desc, err := resolveSourceIP(p.interfaceName); err != nil {
		p.log.Warn("rescan: could not bind egress interface, using OS default routing", "err", err)
	} else {
		p.sourceIP = src
		p.send.localIP = src
		p.log.Info("rescan: egress bound", "interface", desc, "source_ip", src.String())
	}
	if p.icmpEnabled {
		if pinger := p.openPinger("rescan"); pinger != nil {
			p.pinger = pinger
			defer pinger.Close()
		}
	}
	// The on-demand path ignores the configured scope (its targets are chosen
	// by an operator) but never the exclusions.
	p.refreshGuard(ctx)
	targets, excluded := p.withoutExcluded(targets)
	p.log.Info("rescan starting", "targets", len(targets), "excluded", excluded)
	_, _ = p.probeTargets(ctx, targets, sink)
	p.log.Info("rescan complete", "targets", len(targets), "refused_mid_rescan", p.send.refused.Swap(0))
}

// EnumerateTargets expands subnet CIDRs into the probeable host addresses, with
// the same scope guards the scheduled sweep uses (skips network/broadcast and
// over-large ranges). Exposed for the on-demand subnet rescan.
func EnumerateTargets(cidrs []string) (targets []netip.Addr, skipped []string, err error) {
	return enumerateTargets(cidrs)
}

// probeHost runs the probe sequence for one address, emitting only positive
// findings — a host that doesn't answer yields nothing (absence is not a fact).
// It reports whether the host answered, which the sweep counts for the
// collapse warning (2.0 E6).
func (p *Prober) probeHost(ctx context.Context, ip netip.Addr, sink *observation.Sink) (alive bool) {
	ipStr := ip.String()

	if p.pinger != nil {
		if p.limiter.wait(ctx) != nil {
			return
		}
		if ok, _ := p.pinger.ping(ctx, p.send, ip, p.icmpTimeout); ok {
			alive = true
			p.record(ctx, sink, emit{observation.SourceActiveICMP, observation.SubjectIPv4, ipStr, observation.AttrLiveness, "up", confICMPLive})
		}
	}

	// Which ports answered, so the follow-up identity probes below only run where
	// the scan already justifies them (§4.2: no speculative connections).
	open := map[int]bool{}

	if p.tcpEnabled {
		for _, port := range p.ports {
			if p.limiter.wait(ctx) != nil {
				return
			}
			res := probeTCP(ctx, p.send, ipStr, port, p.connectTimeout, p.bannerTimeout)
			switch {
			case res.open:
				alive = true
				open[port] = true
				pp := "tcp/" + strconv.Itoa(port)
				p.record(ctx, sink, emit{observation.SourceActiveTCP, observation.SubjectIPv4, ipStr, observation.AttrOpenPort, pp, confTCPOpen})
				p.record(ctx, sink, emit{observation.SourceActiveTCP, observation.SubjectIPv4, ipStr, observation.AttrLiveness, "up", confTCPLive})
				if p.bannersOn && res.banner != "" {
					p.record(ctx, sink, emit{observation.SourceActiveTCP, observation.SubjectIPv4, ipStr, observation.AttrServiceBanner, pp + "|" + res.banner, confTCPBanner})
					// An SSH banner frequently states the distribution and, on
					// Debian, the release outright. The inference layer reduces
					// the same string to bare "Linux"; this reads what it says.
					p.recordSSHDistro(ctx, sink, ipStr, res.banner)
				}
				// Silence is recorded only as positive evidence: the grab ran
				// (banners on) on a port where a real service must answer, and
				// nothing came back. The decoy heuristic needs it; "no banner
				// recorded" is not the same thing.
				if p.bannersOn && res.silent {
					p.record(ctx, sink, emit{observation.SourceActiveTCP, observation.SubjectIPv4, ipStr, observation.AttrSilentService, pp, confTCPBanner})
				}
			case res.refused:
				alive = true
				p.record(ctx, sink, emit{observation.SourceActiveTCP, observation.SubjectIPv4, ipStr, observation.AttrLiveness, "up", confTCPLive})
			}
		}
	}

	// UDP service scan: only the operator-listed ports (never a default sweep).
	if p.udpEnabled {
		for _, port := range p.udpPorts {
			if p.limiter.wait(ctx) != nil {
				return
			}
			res := probeUDP(ctx, p.send, ipStr, port, p.udpTimeout)
			switch {
			case res.open:
				alive = true
				pp := "udp/" + strconv.Itoa(port)
				p.record(ctx, sink, emit{observation.SourceActiveUDP, observation.SubjectIPv4, ipStr, observation.AttrOpenPort, pp, confUDPOpen})
				p.record(ctx, sink, emit{observation.SourceActiveUDP, observation.SubjectIPv4, ipStr, observation.AttrLiveness, "up", confUDPLive})
			case res.refused:
				alive = true
				p.record(ctx, sink, emit{observation.SourceActiveUDP, observation.SubjectIPv4, ipStr, observation.AttrLiveness, "up", confUDPLive})
			}
		}
	}

	if !alive {
		return
	}

	// TCP behavioral fingerprint: time a connect to a (very likely) closed port
	// to infer the host's TCP-stack / firewall behavior. A weak, corroborating
	// signal the inference layer folds into the OS guess.
	if p.tcpBehavior {
		if behavior := probeTCPBehavior(ctx, p.send, ipStr, p.connectTimeout, p.limiter); behavior != "" {
			p.record(ctx, sink, emit{observation.SourceActiveTCPBeh, observation.SubjectIPv4, ipStr, observation.AttrTCPBehavior, behavior, confTCPBehavior})
		}
	}

	if p.rdnsOn && p.limiter.wait(ctx) == nil {
		if name := reverseDNS(ctx, p.send, ipStr); name != "" {
			p.record(ctx, sink, emit{observation.SourceActiveRDNS, observation.SubjectIPv4, ipStr, observation.AttrHostname, name, confRDNSHost})
		}
	}

	if p.snmpOn && len(p.snmpCommunities) > 0 {
		// Find the first community this host answers to (via sysName), then reuse it
		// for sysDescr — so we don't re-try every community for the second OID.
		community := ""
		for _, c := range p.snmpCommunities {
			if c == "" {
				continue
			}
			if p.limiter.wait(ctx) != nil {
				break
			}
			if name, _ := snmpGet(ctx, p.send, ipStr, c, oidSysName, p.snmpTimeout); name != "" {
				community = c
				p.record(ctx, sink, emit{observation.SourceActiveSNMP, observation.SubjectIPv4, ipStr, observation.AttrHostname, name, confSNMPName})
				break
			}
		}
		if community != "" && p.limiter.wait(ctx) == nil {
			if descr, _ := snmpGet(ctx, p.send, ipStr, community, oidSysDescr, p.snmpTimeout); descr != "" {
				p.record(ctx, sink, emit{observation.SourceActiveSNMP, observation.SubjectIPv4, ipStr, observation.AttrOSGuess, descr, confSNMPDescr})
			}
		}
	}

	// Windows identity: an NTLMSSP CHALLENGE states the host's exact OS build and
	// its NetBIOS/DNS names. Gated on SMB or RDP already being open — the probe
	// never opens a port the scan didn't find. Unauthenticated: the exchange
	// stops at the CHALLENGE and never sends an AUTHENTICATE.
	if p.ntlmOn && (open[445] || open[3389]) && p.limiter.wait(ctx) == nil {
		p.recordNTLM(ctx, sink, ipStr, open[445], open[3389])
	}

	// Proxmox VE: the login page on 8006 states the hypervisor's identity and
	// version to anyone who asks. Gated on the port being open.
	if p.proxmoxOn && open[8006] && p.limiter.wait(ctx) == nil {
		p.recordProxmoxVE(ctx, sink, ipStr)
	}

	// Active mDNS: a unicast Bonjour query surfaces the device's own service
	// advertisements (Fire TV, Apple TV, Chromecast, Ring, Echo, printers, …) and
	// self-reported model= — SPAN-free, the highest-signal identity for consumer
	// gear. Routed through the same classifiers the passive sensor uses.
	var mf *mdnsFindings
	if p.mdnsOn && p.limiter.wait(ctx) == nil {
		mf = p.recordMDNS(ctx, sink, ipStr)
	}

	// Media identity probes: AirPlay (:49152) and Google Cast (:8008) expose an
	// exact model + name over unauthenticated HTTP. They're GATED to hosts the
	// mDNS query already flagged as AirPlay/Cast devices — so we don't hit those
	// ports on every host, only the handful worth the round-trip.
	if p.mediaOn && mf != nil {
		p.recordMedia(ctx, sink, ipStr, mf, open)
	}

	// lockdownd (TCP 62078) — iOS Wi-Fi sync, the service behind Finder/iTunes
	// pairing. A listener here is an iOS-family device and never a Mac, which
	// makes it the one positive tell an iPhone or iPad offers a scanner: they
	// advertise no _device-info, and their MACs are randomized per SSID by
	// default. The OPEN PORT is the signal: a lockdownd TLS handshake says no
	// more about the device family than the listener itself already does.
	//
	// It cannot separate an iPhone from an iPad; that needs a paired GetValue,
	// which needs a trust relationship this project will never establish. The
	// family-level answer is where the evidence honestly stops.
	if open[62078] {
		p.record(ctx, sink, emit{observation.SourceActiveTCP, observation.SubjectIPv4, ipStr, observation.AttrDeviceClass, "mobile device", confLockdownClass})
		p.record(ctx, sink, emit{observation.SourceActiveTCP, observation.SubjectIPv4, ipStr, observation.AttrOSGuess, "iOS", confLockdownOS})
	}

	// ESPHome: gated on the device's own _esphomelib advertisement, so the
	// /events stream is only opened where mDNS already proved what is listening.
	if p.esphomeOn && mf != nil && mf.hasService("_esphomelib") && p.limiter.wait(ctx) == nil {
		p.recordESPHome(ctx, sink, ipStr)
	}

	// Identity without a MAC (E4): identifiers the device publishes itself.
	// SSH and TLS are gated on the ports the scan found open; see deviceid.go
	// for the budget.
	if p.identityOn {
		p.recordDeviceIDs(ctx, sink, ipStr, open)
	}
	return alive
}

// recordNTLM runs the Windows identity probe and emits what the CHALLENGE
// stated. os_guess stays the coarse family — the release goes in os_version, so
// the two are contested separately and the reconciler can attach the version to
// whichever "Windows" wins.
func (p *Prober) recordNTLM(ctx context.Context, sink *observation.Sink, ipStr string, smbOpen, rdpOpen bool) {
	r := probeNTLM(ctx, p.send, ipStr, smbOpen, rdpOpen, p.connectTimeout)
	if r == nil {
		return
	}
	src := observation.SourceActiveNTLM
	// The CHALLENGE proves Windows regardless of whether the build parsed: only
	// a Windows (or Samba) stack answers NTLM at all.
	p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSGuess, "Windows", confNTLMOS})
	if r.osVersion != "" {
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSVersion, r.osVersion, confNTLMOSVersion})
	}
	if name := r.hostname(); name != "" {
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrHostname, name, confNTLMHost})
	}
}

// recordESPHome emits what the /events stream volunteered. The entity-derived
// class is the strong claim; the title is the owner's label and is emitted as a
// hostname at a confidence that reflects being user-editable.
func (p *Prober) recordESPHome(ctx context.Context, sink *observation.Sink, ipStr string) {
	f := probeESPHome(ctx, ipStr, p.esphomeClient)
	if f == nil {
		return
	}
	src := observation.SourceActiveESPHome
	// Answering /events at all proves the firmware, which is the OS here.
	p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSGuess, "ESPHome", confESPHomeOS})
	// Every ESPHome board is an IoT device; the class never varies. What the
	// entity set reveals is what the board DOES, which is model-shaped detail —
	// see esphomeFindings.function.
	p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrDeviceClass, "IoT device", confESPHomeClass})
	if fn := f.function(); fn != "" {
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrModel, fn, confESPHomeGeneric})
	}
	if f.title != "" {
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrHostname, f.title, confESPHomeName})
	}
}

// orderByOpen returns candidates with the ones the scan found open moved to the
// front, preserving the relative order of each group. Every candidate is kept —
// this decides what to try FIRST, not what to try at all.
func orderByOpen(candidates []int, open map[int]bool) []int {
	out := make([]int, 0, len(candidates))
	for _, c := range candidates {
		if open[c] {
			out = append(out, c)
		}
	}
	for _, c := range candidates {
		if !open[c] {
			out = append(out, c)
		}
	}
	return out
}

// recordSSHDistro emits the distribution and release an SSH banner stated.
// Both come from the same source, so the reconciler's corroboration test
// attaches the release to the name whenever this reading wins.
func (p *Prober) recordSSHDistro(ctx context.Context, sink *observation.Sink, ipStr, banner string) {
	d := distroFromSSHBanner(banner)
	if d == nil {
		return
	}
	src := observation.SourceActiveTCP
	p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSGuess, d.name, d.nameConf})
	if d.version != "" {
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSVersion, d.version, d.versionConf})
	}
}

// recordProxmoxVE emits the hypervisor's identity, version and node name.
//
// "Proxmox VE" deliberately outranks the "Debian"/"Linux" that the SSH banner
// and inference produce for the same host: both are true, and the specific one
// is the useful one.
func (p *Prober) recordProxmoxVE(ctx context.Context, sink *observation.Sink, ipStr string) {
	f := probeProxmoxVE(ctx, ipStr, p.pveClient)
	if f == nil {
		return
	}
	src := observation.SourceActiveProxmoxVE
	p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSGuess, "Proxmox VE", confPVEOS})
	p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrDeviceClass, "server", confPVEClass})
	if f.version != "" {
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSVersion, f.version, confPVEVersion})
	}
	if f.nodeName != "" {
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrHostname, f.nodeName, confPVEHost})
	}
}

// recordMDNS runs one active mDNS query, emits device_class/os/model/hostname,
// and returns the findings (nil if the host answered nothing) so downstream
// probes can gate on what was advertised.
func (p *Prober) recordMDNS(ctx context.Context, sink *observation.Sink, ipStr string) *mdnsFindings {
	f := queryMDNS(ctx, p.send, ipStr, p.mdnsTimeout)
	if f == nil {
		return nil
	}
	p.recordMDNSFindings(ctx, sink, ipStr, f)
	return f
}

// recordMDNSFindings records what one unicast mDNS answer showed.
func (p *Prober) recordMDNSFindings(ctx context.Context, sink *observation.Sink, ipStr string, f *mdnsFindings) {
	src := observation.SourceActiveMDNS
	// Service types → device class / OS (e.g. _airplay → media / TV device).
	for _, svc := range f.services {
		if dev, os := passive.ClassifyMDNSService(svc); dev != "" || os != "" {
			if dev != "" {
				p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrDeviceClass, dev, confMDNSClass})
			}
			if os != "" {
				p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSGuess, os, confMDNSOS})
			}
		}
	}
	// TXT model= → OS + either an exact hardware model or a coarse device family.
	// An exact match is a real model (AttrModel, high conf); a prefix-only match
	// is a device class, mirroring the passive sensor's split.
	if f.model != "" {
		if dev, os, precise := passive.ClassifyMDNSModel(f.model); dev != "" || os != "" {
			if precise {
				p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrModel, dev, confMDNSModel})
			} else if dev != "" {
				p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrDeviceClass, dev, confMDNSModelGeneric})
			}
			if os != "" {
				p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSGuess, os, confMDNSOS})
			}
		}
	}
	if f.name != "" {
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrHostname, f.name, confMDNSHost})
	}
	// Read from the answer the query already drew, so it costs no packet, but
	// it keys hosts like the identity probes do, so the same toggle turns it off.
	if f.hapID != "" && p.identityOn {
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrDeviceID, f.hapID, observation.ConfDeviceIDHigh})
	}
}

// recordMedia runs the media HTTP identity probes that the host's mDNS
// advertisement warrants: AirPlay only when an Apple AirPlay/RAOP service was
// seen, Google Cast (:8008) only when a Cast/DIAL service was seen.
//
// open ORDERS the AirPlay attempt — ports the scan found open are tried first,
// so a Mac (which answers on 7000) and an iOS device (49152) are each reached in
// one request. It is deliberately not a gate: the device's own mDNS
// advertisement is what justifies the probe, and an operator who trimmed the
// scanned-port list should not thereby lose the identification.
func (p *Prober) recordMedia(ctx context.Context, sink *observation.Sink, ipStr string, mf *mdnsFindings, open map[int]bool) {
	var probes []func(context.Context, string, *http.Client) mediaFindings
	if mf.hasService("_airplay", "_raop", "_airplay-p2p", "_appletv-v2") {
		ports := orderByOpen(airplayPorts, open)
		probes = append(probes, func(ctx context.Context, host string, c *http.Client) mediaFindings {
			return probeAirPlay(ctx, host, ports, c)
		})
	}
	if mf.hasService("_googlecast", "_dial", "_androidtvremote2") {
		probes = append(probes, probeGoogleCast)
	}
	for _, probe := range probes {
		if p.limiter.wait(ctx) != nil {
			return
		}
		f := probe(ctx, ipStr, p.mediaClient)
		if f.empty() {
			continue
		}
		src := observation.SourceActiveMedia
		if f.deviceClass != "" {
			p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrDeviceClass, f.deviceClass, confMediaClass})
		}
		if f.model != "" {
			p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrModel, f.model, confMediaModel})
		}
		if f.os != "" {
			p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSGuess, f.os, confMediaOS})
			// The version only ever accompanies the name from the same read — the
			// reconciler drops an os_version whose source did not also state the
			// winning os_guess, so emitting one without the other is wasted.
			if f.osVersion != "" {
				p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrOSVersion, f.osVersion, confMediaOSVersion})
			}
		}
		if f.name != "" {
			p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrHostname, f.name, confMediaName})
		}
	}
}

// harvestARP reads the kernel ARP cache and emits a ground-truth MAC↔IP binding
// for every in-scope address that resolved during the sweep.
func (p *Prober) harvestARP(ctx context.Context, targets []netip.Addr, sink *observation.Sink) {
	table := arpTable()
	if len(table) == 0 {
		return
	}
	inScope := make(map[string]bool, len(targets))
	for _, t := range targets {
		inScope[t.String()] = true
	}
	for ip, mac := range table {
		if !inScope[ip] {
			continue
		}
		p.record(ctx, sink, emit{observation.SourceActiveARP, observation.SubjectMAC, mac, observation.AttrIPBinding, ip, confARPBinding})
	}
}

func (p *Prober) record(ctx context.Context, sink *observation.Sink, e emit) {
	if _, err := sink.Record(ctx, e.source, e.subjectType, e.subject, e.attr, e.value, e.confidence); err != nil {
		p.log.Debug("active observation rejected", "attr", e.attr, "err", fmt.Sprint(err))
	}
}
