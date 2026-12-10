package active

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/exclusion"
	"github.com/breed007/Tessera/internal/observation"
)

// wire counts every send the prober attempts, per destination, at the seam
// below the guard: if a packet would have left, it is counted here.
type wire struct {
	mu    sync.Mutex
	sends map[netip.Addr]int
	kinds map[string]int // technique-level: what kind of send ("tcp", "udp", "ptr", "icmp")
}

func newWire() *wire { return &wire{sends: map[netip.Addr]int{}, kinds: map[string]int{}} }

func (w *wire) note(kind, host string) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		panic("send to a non-literal host: " + host)
	}
	w.mu.Lock()
	w.sends[ip.Unmap()]++
	w.kinds[kind]++
	w.mu.Unlock()
}

func (w *wire) count(ip netip.Addr) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sends[ip]
}

func (w *wire) total() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, c := range w.sends {
		n += c
	}
	return n
}

// attach routes s's dials and lookups into the wire. Dials "succeed" with a
// connection that accepts writes and never answers, so TCP ports read as open
// and the probes gated on them run.
func (w *wire) attach(s *sender) {
	s.dialFn = func(_ context.Context, _ *net.Dialer, network, address string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(address)
		w.note(strings.TrimRight(network, "46"), host)
		return silentConn{}, nil
	}
	s.lookupAddrFn = func(_ context.Context, addr string) ([]string, error) {
		w.note("ptr", addr)
		return nil, errors.New("no PTR")
	}
}

// icmpWire is an ICMP socket that counts echo requests by destination.
type icmpWire struct {
	w      *wire
	closed chan struct{}
	once   sync.Once
}

func (c *icmpWire) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *icmpWire) WriteTo(b []byte, dst net.Addr) (int, error) {
	ip, _ := peerAddr(dst)
	c.w.note("icmp", ip.String())
	return len(b), nil
}

func (c *icmpWire) Close() error { c.once.Do(func() { close(c.closed) }); return nil }

func (w *wire) pinger() *icmpPinger {
	p := &icmpPinger{conn: &icmpWire{w: w, closed: make(chan struct{})}, mode: icmpRaw, waiters: map[echoKey]chan struct{}{}, done: make(chan struct{})}
	go p.readLoop()
	return p
}

type silentConn struct{}

func (silentConn) Read([]byte) (int, error)         { return 0, os.ErrDeadlineExceeded }
func (silentConn) Write(b []byte) (int, error)      { return len(b), nil }
func (silentConn) Close() error                     { return nil }
func (silentConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (silentConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (silentConn) SetDeadline(time.Time) error      { return nil }
func (silentConn) SetReadDeadline(time.Time) error  { return nil }
func (silentConn) SetWriteDeadline(time.Time) error { return nil }

// setGuard is a Guard over a mutable set, for flipping an exclusion on
// mid-probe.
type setGuard struct {
	mu  sync.Mutex
	set map[netip.Addr]bool
}

func (g *setGuard) Blocked(ip netip.Addr) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.set[ip]
}

func (g *setGuard) add(ip netip.Addr) {
	g.mu.Lock()
	g.set[ip] = true
	g.mu.Unlock()
}

// Every technique sends through the sender: against an allowed address each
// one reaches the wire, and against an excluded one none does. A technique
// that dialed on its own would show up here as a send the guard never saw.
func TestEveryTechniqueChecksTheGuard(t *testing.T) {
	allowed := netip.MustParseAddr("192.0.2.10")
	excluded := netip.MustParseAddr("192.0.2.20")
	mf := &mdnsFindings{services: []string{"_airplay", "_googlecast"}}

	techniques := map[string]func(ctx context.Context, p *Prober, ip string){
		"tcp": func(ctx context.Context, p *Prober, ip string) {
			probeTCP(ctx, p.send, ip, 22, time.Second, time.Millisecond)
		},
		"udp": func(ctx context.Context, p *Prober, ip string) { probeUDP(ctx, p.send, ip, 161, time.Millisecond) },
		"snmp": func(ctx context.Context, p *Prober, ip string) {
			_, _ = snmpGet(ctx, p.send, ip, "public", oidSysName, time.Millisecond)
		},
		"mdns": func(ctx context.Context, p *Prober, ip string) { queryMDNS(ctx, p.send, ip, time.Millisecond) },
		"ntlm-smb": func(ctx context.Context, p *Prober, ip string) {
			probeNTLM(ctx, p.send, ip, true, false, time.Millisecond)
		},
		"ntlm-rdp": func(ctx context.Context, p *Prober, ip string) {
			probeNTLM(ctx, p.send, ip, false, true, time.Millisecond)
		},
		"tcp-behavior": func(ctx context.Context, p *Prober, ip string) {
			probeTCPBehavior(ctx, p.send, ip, time.Millisecond, p.limiter)
		},
		"reverse-dns":   func(ctx context.Context, p *Prober, ip string) { reverseDNS(ctx, p.send, ip) },
		"proxmox":       func(ctx context.Context, p *Prober, ip string) { probeProxmoxVE(ctx, ip, p.pveClient) },
		"airplay":       func(ctx context.Context, p *Prober, ip string) { probeAirPlay(ctx, ip, airplayPorts, p.mediaClient) },
		"google-cast":   func(ctx context.Context, p *Prober, ip string) { probeGoogleCast(ctx, ip, p.mediaClient) },
		"media-records": func(ctx context.Context, p *Prober, ip string) { p.recordMedia(ctx, discardSink(), ip, mf, nil) },
		"esphome":       func(ctx context.Context, p *Prober, ip string) { probeESPHome(ctx, ip, p.esphomeClient) },
		"ssh-host-key": func(ctx context.Context, p *Prober, ip string) {
			probeSSHHostKey(ctx, p.send, ip, 22, time.Millisecond)
		},
		"tls-leaf": func(ctx context.Context, p *Prober, ip string) { probeTLSLeaf(ctx, p.send, ip, 443, time.Millisecond) },
		"ssdp-udn": func(ctx context.Context, p *Prober, ip string) { probeSSDPUDN(ctx, p.send, ip, 1900, time.Millisecond) },
		"device-ids": func(ctx context.Context, p *Prober, ip string) {
			p.recordDeviceIDs(ctx, discardSink(), ip, map[int]bool{22: true, 443: true, 8006: true})
		},
		"icmp": func(ctx context.Context, p *Prober, ip string) {
			_, _ = p.pinger.ping(ctx, p.send, netip.MustParseAddr(ip), time.Millisecond)
		},
	}
	for name, run := range techniques {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			w := newWire()
			guard := &setGuard{set: map[netip.Addr]bool{excluded: true}}
			p := NewProber(Config{Guard: guard, MaxProbesPerSec: 100000}, nil)
			w.attach(p.send)
			p.pinger = w.pinger()
			defer p.pinger.Close()

			run(ctx, p, excluded.String())
			if n := w.count(excluded); n != 0 {
				t.Fatalf("%d send(s) reached an excluded address", n)
			}
			run(ctx, p, allowed.String())
			if w.count(allowed) == 0 {
				t.Fatalf("no send reached the wire for an allowed address: the technique does not go through the sender")
			}
		})
	}
}

// An exclusion that lands while a host is being probed stops the very next
// send to it: the guard is consulted per send, not once per host.
func TestExclusionMidProbeStopsTheNextSend(t *testing.T) {
	target := netip.MustParseAddr("192.0.2.30")
	w := newWire()
	guard := &setGuard{set: map[netip.Addr]bool{}}
	p := NewProber(Config{
		Guard: guard, TCPPorts: []int{22, 80, 443, 445, 3389, 8006}, UDPPorts: []int{161},
		TCP: true, UDP: true, Banners: true, ReverseDNS: true, SNMP: true, SNMPCommunities: []string{"public"},
		MDNS: true, Media: true, NTLM: true, Proxmox: true, ESPHome: true, Identity: true, TCPBehavioral: true,
		MaxProbesPerSec: 100000,
	}.WithTechniques(), nil)
	w.attach(p.send)
	inner := p.send.dialFn
	p.send.dialFn = func(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
		c, err := inner(ctx, d, network, address)
		guard.add(target) // excluded the moment the first packet left
		return c, err
	}
	p.probeHost(context.Background(), target, discardSink())
	if n := w.count(target); n != 1 {
		t.Fatalf("%d sends reached the address; want exactly the one before the exclusion", n)
	}
	if p.send.refused.Load() == 0 {
		t.Error("no later send was refused; the rest of the probe never tried, so this test proves nothing")
	}
}

// fakeStore backs a real exclusion registry for the sweep test.
type fakeStore struct {
	rows []entity.Exclusion
	snap entity.Snapshot
}

func (f *fakeStore) ListExclusions(context.Context) ([]entity.Exclusion, error) { return f.rows, nil }
func (f *fakeStore) SetExclusionResolved(context.Context, int64, []string, time.Time) error {
	return nil
}
func (f *fakeStore) LoadEntities(context.Context) (entity.Snapshot, error) { return f.snap, nil }

type fakeResolver map[string][]netip.Addr

func (r fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

// A full sweep with every technique on: excluded IP, CIDR, MAC and FQDN
// targets receive no packets at all, counted at the socket, while their
// neighbors are probed.
func TestSweepSendsNothingToExcludedTargets(t *testing.T) {
	a := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	hostID := int64(1)
	st := &fakeStore{
		rows: []entity.Exclusion{
			{ID: 1, Kind: entity.TargetIP, Target: "192.0.2.1", Reach: entity.ReachNoProbe, Origin: entity.OriginOperator},
			{ID: 2, Kind: entity.TargetCIDR, Target: "192.0.2.4/30", Reach: entity.ReachNoProbe, Origin: entity.OriginOperator},
			{ID: 3, Kind: entity.TargetMAC, Target: "00:00:5e:00:53:01", Reach: entity.ReachNoProbe, Origin: entity.OriginOperator},
			{ID: 4, Kind: entity.TargetFQDN, Target: "decoy.example", Reach: entity.ReachHidden, Origin: entity.OriginOperator},
			// Neither of these applies: one has expired, one awaits approval.
			{ID: 5, Kind: entity.TargetIP, Target: "192.0.2.12", Reach: entity.ReachNoProbe, Origin: entity.OriginOperator, ExpiresAt: ptrTime(time.Now().Add(-time.Hour))},
			{ID: 6, Kind: entity.TargetIP, Target: "192.0.2.13", Reach: entity.ReachNoProbe, Origin: entity.OriginSuggested},
			// no-alert does not stop probing.
			{ID: 7, Kind: entity.TargetIP, Target: "192.0.2.14", Reach: entity.ReachNoAlert, Origin: entity.OriginOperator},
		},
		snap: entity.Snapshot{
			Interfaces: []entity.Interface{{HostID: hostID, MAC: "00:00:5e:00:53:01"}},
			Addresses:  []entity.Address{{IP: "192.0.2.9", HostID: &hostID, State: entity.StateActive}},
		},
	}
	reg := exclusion.New(st, nil)
	reg.SetResolver(fakeResolver{"decoy.example": {a("192.0.2.11")}})

	w := newWire()
	p := NewProber(Config{
		Subnets: []string{"192.0.2.0/28"}, Guard: reg,
		TCPPorts: []int{22, 445, 3389, 8006}, UDPPorts: []int{161},
		ICMP: true, TCP: true, UDP: true, Banners: true, ReverseDNS: true, SNMP: true, SNMPCommunities: []string{"public"},
		MDNS: true, Media: true, NTLM: true, Proxmox: true, ESPHome: true, TCPBehavioral: true, ThoroughWake: true,
		MaxProbesPerSec: 100000,
	}.WithTechniques(), nil)
	p.icmpTimeout, p.mdnsTimeout, p.snmpTimeout, p.udpTimeout = time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond
	w.attach(p.send)
	p.pinger = w.pinger()
	defer p.pinger.Close()

	// A completed sweep is one cycle for the collapse warning (2.0 E6).
	cycles := 0
	p.SetCycleObserver(func(name string, _ collector.Cycle) {
		if name != "active" {
			t.Errorf("sweep reported as %q", name)
		}
		cycles++
	})

	p.sweep(context.Background(), discardSink())

	if cycles != 1 {
		t.Errorf("a completed sweep reported %d cycles, want 1", cycles)
	}
	for _, ip := range []string{"192.0.2.1", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.9", "192.0.2.11"} {
		if n := w.count(a(ip)); n != 0 {
			t.Errorf("%s is excluded but received %d send(s)", ip, n)
		}
	}
	for _, ip := range []string{"192.0.2.2", "192.0.2.3", "192.0.2.8", "192.0.2.10", "192.0.2.12", "192.0.2.13", "192.0.2.14"} {
		if w.count(a(ip)) == 0 {
			t.Errorf("%s is not excluded but was never probed", ip)
		}
	}
	for _, kind := range []string{"tcp", "udp", "ptr", "icmp"} {
		if w.kinds[kind] == 0 {
			t.Errorf("no %s send reached the wire at all; the sweep did not exercise it", kind)
		}
	}
}

// The on-demand rescan ignores the configured scope, but never the exclusions.
func TestProbeOnceHonorsExclusions(t *testing.T) {
	excluded, allowed := netip.MustParseAddr("192.0.2.40"), netip.MustParseAddr("192.0.2.41")
	w := newWire()
	p := NewProber(Config{Guard: &setGuard{set: map[netip.Addr]bool{excluded: true}}, TCPPorts: []int{22}, MaxProbesPerSec: 100000}, nil)
	w.attach(p.send)
	p.ProbeOnce(context.Background(), []netip.Addr{excluded, allowed}, discardSink())
	if n := w.count(excluded); n != 0 {
		t.Errorf("rescan sent %d packet(s) to an excluded address", n)
	}
	if w.count(allowed) == 0 {
		t.Error("rescan did not probe the allowed address")
	}
}

// The source-level half of the guarantee: outside sender.go, nothing in this
// package may open a socket, build an HTTP client or transport, or resolve a
// name. A new technique that dials on its own fails here before it can send a
// packet the guard never saw.
func TestNoTechniqueBypassesTheSender(t *testing.T) {
	// Packages that talk only to endpoints the operator configured by name
	// (a controller, hypervisors, a DNS server, Fingerbank). Exclusions govern
	// discovery probes, not integrations, so these are outside the guard by
	// design (ARCHITECTURE §4.4). Webhook alerts live outside the collectors.
	configuredEndpoints := map[string]string{
		"unifi":      "the configured UniFi controller",
		"proxmox":    "the configured Proxmox hypervisors",
		"dns":        "the configured DNS server",
		"fingerbank": "the Fingerbank API",
	}
	// Each exception is a send the guard cannot apply to, scoped to the
	// function that makes it, with the reason. A file mapped to nil is
	// skipped entirely.
	allowed := map[string]map[string][]string{
		"active/sender.go": nil, // the seam itself
		// A UDP "connect" to a public address asks the kernel which source
		// address it would use. A UDP connect sends nothing.
		"active/egress.go": {"*": {"net.Dial"}},
		// The ICMP socket is opened once; every echo goes through ping, which
		// checks the guard first (TestEveryTechniqueChecksTheGuard).
		"active/icmp.go": {"listenICMP": {"icmp.ListenPacket"}, "ping": {".WriteTo"}},
		// Reads the local ARP cache; nothing goes on the wire.
		"active/arpcache.go": {"*": {"exec.Command"}},
	}
	forbidden := map[string]bool{
		"Dial": true, "DialContext": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true, "DialTimeout": true,
		"Listen": true, "ListenPacket": true, "ListenUDP": true, "ListenIP": true, "ListenMulticastUDP": true,
		"WriteTo": true, "WriteToUDP": true, "WriteToUDPAddrPort": true, "WriteToIP": true, "WriteMsgUDP": true, "WriteMsgIP": true,
		"LookupAddr": true, "LookupHost": true, "LookupIP": true, "LookupNetIP": true,
		"dialFn": true, "lookupAddrFn": true,
	}
	// Package-level calls that send with something the sender did not build.
	forbiddenQualified := map[string]bool{
		"http.Get": true, "http.Post": true, "http.Head": true, "http.PostForm": true,
		"http.DefaultClient": true, "http.DefaultTransport": true,
		"exec.Command": true, "exec.CommandContext": true,
	}
	// Raw socket packages: their sending calls are sends the guard cannot see.
	// (Their error constants, such as ECONNREFUSED, are fine.)
	rawPackages := map[string]bool{"syscall": true, "golang.org/x/sys/unix": true}
	rawSends := map[string]bool{
		"Socket": true, "Connect": true, "Bind": true, "Write": true, "Writev": true, "Pwrite": true,
		"Sendto": true, "Sendmsg": true, "SendmsgN": true, "Sendmmsg": true,
		"Syscall": true, "Syscall6": true, "RawSyscall": true, "RawSyscall6": true,
	}

	root := ".."
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if _, ok := configuredEndpoints[d.Name()]; ok {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 20 {
		t.Fatalf("scanned only %d files; the walk is broken", len(files))
	}
	fset := token.NewFileSet()
	for _, path := range files {
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		exceptions, listed := allowed[rel]
		if listed && exceptions == nil {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		raw := map[string]bool{}
		for _, imp := range file.Imports {
			ip := strings.Trim(imp.Path.Value, `"`)
			if rawPackages[ip] {
				name := filepath.Base(ip)
				if imp.Name != nil {
					name = imp.Name.Name
				}
				raw[name] = true
			}
		}
		ok := func(scope, name string) bool {
			for _, sc := range []string{scope, "*"} {
				if slices.Contains(exceptions[sc], name) {
					return true
				}
			}
			return false
		}
		for _, decl := range file.Decls {
			scope := ""
			switch d := decl.(type) {
			case *ast.FuncDecl:
				scope = d.Name.Name
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					if vs, isVal := sp.(*ast.ValueSpec); isVal && len(vs.Names) > 0 {
						scope = vs.Names[0].Name
					}
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					name := "." + n.Sel.Name
					pkg := ""
					if id, isIdent := n.X.(*ast.Ident); isIdent {
						pkg = id.Name
						name = id.Name + "." + n.Sel.Name
					}
					if raw[pkg] && rawSends[n.Sel.Name] {
						t.Errorf("%s: %s uses a raw socket package outside the sender", fset.Position(n.Pos()), name)
						return true
					}
					if !forbidden[n.Sel.Name] && !forbiddenQualified[name] {
						return true
					}
					if ok(scope, name) || ok(scope, "."+n.Sel.Name) {
						return true
					}
					t.Errorf("%s: %s sends or resolves outside the sender", fset.Position(n.Pos()), name)
				case *ast.CompositeLit:
					if sel, isSel := n.Type.(*ast.SelectorExpr); isSel {
						if id, isIdent := sel.X.(*ast.Ident); isIdent && ((id.Name == "net" && (sel.Sel.Name == "Dialer" || sel.Sel.Name == "Resolver")) ||
							(id.Name == "http" && (sel.Sel.Name == "Client" || sel.Sel.Name == "Transport"))) {
							t.Errorf("%s: %s.%s built outside the sender", fset.Position(n.Pos()), id.Name, sel.Sel.Name)
						}
					}
				}
				return true
			})
		}
	}
}

func ptrTime(t time.Time) *time.Time { return &t }

type discardAppender struct{ n atomic.Int64 }

func (d *discardAppender) Append(context.Context, observation.Observation) (int64, error) {
	return d.n.Add(1), nil
}

func discardSink() *observation.Sink { return observation.NewSink("active", &discardAppender{}) }
