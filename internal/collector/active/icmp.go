package active

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// icmpPinger sends ICMP echo requests to confirm liveness (§4.2). If no socket
// can be opened, newICMPPinger returns an error and the prober runs without
// ICMP: TCP-connect still provides liveness, so it degrades rather than fails.
//
// Two socket kinds, tried in order:
//
//   - Datagram ICMP ("udp4"). Needs no privilege on macOS. On Linux it needs
//     the process's group inside net.ipv4.ping_group_range, which many
//     distributions ship disabled ("1 0") and some containers set to nobody
//     only. There it fails with "permission denied".
//   - Raw ICMP ("ip4:icmp"). Needs CAP_NET_RAW, which the systemd unit grants
//     for exactly this purpose. Through 1.1.2 the code never tried it, so a
//     packaged install with the capability still ran without ICMP.
//
// Matching replies differs by kind. On a datagram socket the kernel rewrites
// the echo ID to the socket's local port, so an ID chosen here never comes
// back; the kernel delivers only this socket's replies, so (peer, sequence) is
// enough. A raw socket receives EVERY echo reply on the host, including those
// for another process's ping, so there the ID is ours to set and is checked
// as well as (peer, sequence).
//
// One goroutine owns every read. Callers share the socket, so a reader per
// caller would steal each other's replies and reset each other's deadlines.
type icmpPinger struct {
	conn icmpConn
	mode icmpMode
	id   int // echo ID; checked only on a raw socket

	mu      sync.Mutex
	seq     int
	waiters map[echoKey]chan struct{}

	done chan struct{}
}

// icmpConn is the part of *icmp.PacketConn the pinger uses, so tests can stand
// in for a socket they could not open.
type icmpConn interface {
	ReadFrom(b []byte) (int, net.Addr, error)
	WriteTo(b []byte, dst net.Addr) (int, error)
	Close() error
}

type icmpMode int

const (
	icmpDatagram icmpMode = iota
	icmpRaw
)

func (m icmpMode) String() string {
	if m == icmpRaw {
		return "raw socket (CAP_NET_RAW)"
	}
	return "datagram socket"
}

// echoKey identifies one outstanding echo request.
type echoKey struct {
	ip  netip.Addr
	seq int
}

// listenICMP opens an ICMP socket. A variable so tests can refuse one kind.
var listenICMP = func(network, address string) (icmpConn, error) {
	return icmp.ListenPacket(network, address)
}

// newICMPPinger opens the echo socket, datagram first and raw second. sourceIP,
// when valid, binds it to the management interface so echo requests never
// originate from a capture NIC.
func newICMPPinger(sourceIP netip.Addr) (*icmpPinger, error) {
	listenAddr := "0.0.0.0"
	if sourceIP.IsValid() {
		listenAddr = sourceIP.String()
	}
	mode := icmpDatagram
	conn, dgErr := listenICMP("udp4", listenAddr)
	if dgErr != nil {
		var rawErr error
		if conn, rawErr = listenICMP("ip4:icmp", listenAddr); rawErr != nil {
			return nil, fmt.Errorf("datagram ICMP: %v; raw ICMP: %w", dgErr, rawErr)
		}
		mode = icmpRaw
	}
	p := &icmpPinger{
		conn:    conn,
		mode:    mode,
		id:      os.Getpid() & 0xffff,
		waiters: make(map[echoKey]chan struct{}),
		done:    make(chan struct{}),
	}
	go p.readLoop()
	return p, nil
}

// readLoop hands each echo reply to the caller waiting on it. It exits when the
// socket is closed.
func (p *icmpPinger) readLoop() {
	defer close(p.done)
	rb := make([]byte, 1500)
	for {
		n, peer, err := p.conn.ReadFrom(rb)
		if err != nil {
			return // socket closed
		}
		ip, seq, ok := p.parseEchoReply(rb[:n], peer)
		if !ok {
			continue
		}
		p.mu.Lock()
		ch, waiting := p.waiters[echoKey{ip, seq}]
		if waiting {
			delete(p.waiters, echoKey{ip, seq})
		}
		p.mu.Unlock()
		if waiting {
			close(ch)
		}
	}
}

// parseEchoReply extracts the replying address and sequence from an ICMPv4 echo
// reply. On a raw socket a reply carrying another ID belongs to some other
// process and is dropped; on a datagram socket the ID is ignored (see
// icmpPinger).
func (p *icmpPinger) parseEchoReply(b []byte, peer net.Addr) (netip.Addr, int, bool) {
	rm, err := icmp.ParseMessage(1, b) // 1 = IPv4 ICMP protocol number
	if err != nil || rm.Type != ipv4.ICMPTypeEchoReply {
		return netip.Addr{}, 0, false
	}
	echo, ok := rm.Body.(*icmp.Echo)
	if !ok {
		return netip.Addr{}, 0, false
	}
	if p.mode == icmpRaw && echo.ID != p.id {
		return netip.Addr{}, 0, false
	}
	ip, ok := peerAddr(peer)
	if !ok {
		return netip.Addr{}, 0, false
	}
	return ip, echo.Seq, true
}

// ping sends one echo request and waits up to timeout for the matching reply.
// The sender's guard is checked first: an excluded address gets no echo.
func (p *icmpPinger) ping(ctx context.Context, s *sender, ip netip.Addr, timeout time.Duration) (bool, error) {
	if s.blocked(ip) {
		return false, errExcluded
	}
	ch := make(chan struct{})
	p.mu.Lock()
	p.seq = (p.seq + 1) & 0xffff
	seq := p.seq
	key := echoKey{ip, seq}
	p.waiters[key] = ch
	p.mu.Unlock()

	// A reply removes the waiter itself; this covers timeout and send failure.
	defer func() {
		p.mu.Lock()
		delete(p.waiters, key)
		p.mu.Unlock()
	}()

	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: p.id, Seq: seq, Data: []byte("tessera")},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return false, err
	}
	var dst net.Addr = &net.UDPAddr{IP: net.IP(ip.AsSlice())}
	if p.mode == icmpRaw {
		dst = &net.IPAddr{IP: net.IP(ip.AsSlice())}
	}
	if _, err := p.conn.WriteTo(wb, dst); err != nil {
		return false, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true, nil
	case <-timer.C:
		return false, nil // no reply is not a fact
	case <-ctx.Done():
		return false, nil
	case <-p.done:
		return false, nil
	}
}

func (p *icmpPinger) Close() {
	if p.conn != nil {
		_ = p.conn.Close()
	}
}

// peerAddr returns the address a reply came from.
func peerAddr(peer net.Addr) (netip.Addr, bool) {
	var raw net.IP
	switch a := peer.(type) {
	case *net.UDPAddr:
		raw = a.IP
	case *net.IPAddr:
		raw = a.IP
	default:
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(raw)
	return ip.Unmap(), ok
}
