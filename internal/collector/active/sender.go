package active

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Guard decides, at the moment of sending, whether an address may receive a
// probe (2.0 E2 no-probe exclusions). *exclusion.Registry implements it.
type Guard interface {
	Blocked(ip netip.Addr) bool
}

// Refresher is implemented by a Guard whose targets need resolving each cycle
// (MAC targets to their current addresses, FQDNs through DNS). The prober calls
// it at the start of every sweep and rescan with the kernel's ARP table.
type Refresher interface {
	Refresh(ctx context.Context, arp map[string]string) error
}

// errExcluded is what every send path returns for an excluded destination.
var errExcluded = errors.New("active: destination is excluded from probing")

// sender is the only way the prober puts a packet on the wire. Every technique
// (TCP, UDP, SNMP, mDNS, NTLM, the HTTP identity probes, ICMP, reverse DNS)
// opens its socket or sends its datagram through here, and every call checks
// the guard first, so an address excluded mid-sweep is skipped from the next
// send on. TestNoTechniqueBypassesTheSender enforces that nothing else in this
// package dials.
type sender struct {
	guard Guard

	// localIP pins the source address to the management interface so probes
	// never leave through a capture NIC. Set once at Run or ProbeOnce, before
	// any probe goroutine starts.
	localIP netip.Addr

	// dialFn opens the connection. The default is the Dialer; tests count
	// through it.
	dialFn func(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error)

	// lookupAddrFn is the PTR lookup behind reverse DNS.
	lookupAddrFn func(ctx context.Context, addr string) ([]string, error)

	refused atomic.Int64 // sends refused by the guard since the last reset
}

func newSender(guard Guard) *sender {
	return &sender{
		guard: guard,
		dialFn: func(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
			return d.DialContext(ctx, network, address)
		},
		lookupAddrFn: net.DefaultResolver.LookupAddr,
	}
}

// blocked reports whether ip is excluded right now, counting the refusal.
func (s *sender) blocked(ip netip.Addr) bool {
	if s.guard == nil || !s.guard.Blocked(ip.Unmap()) {
		return false
	}
	s.refused.Add(1)
	return true
}

// blockedHost is blocked for a host string. Anything that is not an IP literal
// is refused: the prober only ever addresses hosts by IP, and a name would
// reach an address the guard never saw.
func (s *sender) blockedHost(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		s.refused.Add(1)
		return true
	}
	return s.blocked(ip)
}

// dial opens a TCP or UDP connection to ip:port from the management interface.
func (s *sender) dial(ctx context.Context, network, ip string, port int, timeout time.Duration) (net.Conn, error) {
	return s.dialAddress(ctx, network, net.JoinHostPort(ip, strconv.Itoa(port)), timeout)
}

func (s *sender) dialAddress(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if s.blockedHost(host) {
		return nil, errExcluded
	}
	d := &net.Dialer{Timeout: timeout}
	if s.localIP.IsValid() {
		if strings.HasPrefix(network, "udp") {
			d.LocalAddr = &net.UDPAddr{IP: s.localIP.AsSlice()}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: s.localIP.AsSlice()}
		}
	}
	return s.dialFn(ctx, d, network, address)
}

// lookupAddr is reverse DNS. The PTR query goes to the configured resolver,
// never to the host, but an excluded address gets no lookup either: the rule
// an operator reads is "Tessera does no active work on this address", and that
// is simpler to trust than a list of which techniques count.
func (s *sender) lookupAddr(ctx context.Context, ip string) ([]string, error) {
	if s.blockedHost(ip) {
		return nil, errExcluded
	}
	return s.lookupAddrFn(ctx, ip)
}

// httpClient returns a client whose every connection goes through the sender.
// RoundTrip checks the request's host as well as the dial, so a proxy from the
// environment can never carry a request the guard would refuse; proxies are
// turned off besides, since a LAN identity probe has no business leaving
// through one.
func (s *sender) httpClient(timeout time.Duration, insecureTLS bool) *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return s.dialAddress(ctx, network, address, 4*time.Second)
		},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 4 * time.Second,
	}
	if insecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // Proxmox self-signed default; see proxmoxve.go
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     guardedTransport{s: s, next: tr},
		CheckRedirect: noRedirect,
	}
}

type guardedTransport struct {
	s    *sender
	next http.RoundTripper
}

func (g guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if g.s.blockedHost(req.URL.Hostname()) {
		return nil, fmt.Errorf("%w: %s", errExcluded, req.URL.Hostname())
	}
	return g.next.RoundTrip(req)
}
