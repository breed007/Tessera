package active

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// icmpPinger sends ICMP echo requests to confirm liveness (§4.2). It uses an
// UNPRIVILEGED datagram-ICMP socket ("udp4"), which works without root on macOS
// and on Linux where net.ipv4.ping_group_range permits it. If the socket can't
// open (locked-down container, missing capability), newICMPPinger returns an
// error and the prober simply runs without ICMP — TCP-connect still provides
// liveness, so the prober degrades gracefully rather than failing.
//
// Replies are matched on (peer address, sequence), never on the echo ID: on
// Linux the kernel rewrites the ID of a datagram-ICMP socket to the socket's own
// local port, so an ID chosen here never comes back. The kernel already delivers
// only this socket's replies, which is the demultiplexing the ID was for.
//
// One goroutine owns every read. Callers share the socket, so a reader per
// caller would steal each other's replies and reset each other's deadlines.
type icmpPinger struct {
	conn *icmp.PacketConn

	mu      sync.Mutex
	seq     int
	waiters map[echoKey]chan struct{}

	done chan struct{}
}

// echoKey identifies one outstanding echo request.
type echoKey struct {
	ip  netip.Addr
	seq int
}

// newICMPPinger opens the echo socket. sourceIP, when valid, binds it to the
// management interface so echo requests never originate from a capture NIC.
func newICMPPinger(sourceIP netip.Addr) (*icmpPinger, error) {
	listenAddr := "0.0.0.0"
	if sourceIP.IsValid() {
		listenAddr = sourceIP.String()
	}
	conn, err := icmp.ListenPacket("udp4", listenAddr)
	if err != nil {
		return nil, err
	}
	p := &icmpPinger{
		conn:    conn,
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
		ip, seq, ok := parseEchoReply(rb[:n], peer)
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
// reply. The echo ID is deliberately ignored (see icmpPinger).
func parseEchoReply(b []byte, peer net.Addr) (netip.Addr, int, bool) {
	rm, err := icmp.ParseMessage(1, b) // 1 = IPv4 ICMP protocol number
	if err != nil || rm.Type != ipv4.ICMPTypeEchoReply {
		return netip.Addr{}, 0, false
	}
	echo, ok := rm.Body.(*icmp.Echo)
	if !ok {
		return netip.Addr{}, 0, false
	}
	ip, ok := peerAddr(peer)
	if !ok {
		return netip.Addr{}, 0, false
	}
	return ip, echo.Seq, true
}

// ping sends one echo request and waits up to timeout for the matching reply.
func (p *icmpPinger) ping(ctx context.Context, ip netip.Addr, timeout time.Duration) (bool, error) {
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
		Body: &icmp.Echo{Seq: seq, Data: []byte("tessera")},
	}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return false, err
	}
	dst := &net.UDPAddr{IP: net.IP(ip.AsSlice())}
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
