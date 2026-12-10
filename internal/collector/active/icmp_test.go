package active

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// The kernel rewrites the echo ID on Linux datagram-ICMP sockets, so a reply
// must be accepted whatever ID it carries.
func TestParseEchoReplyIgnoresID(t *testing.T) {
	msg := icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: 0xBEEF, Seq: 7, Data: []byte("tessera")}}
	b, err := msg.Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	dg := &icmpPinger{mode: icmpDatagram, id: 1}
	ip, seq, ok := dg.parseEchoReply(b, &net.UDPAddr{IP: net.ParseIP("192.0.2.9")})
	if !ok || seq != 7 || ip != netip.MustParseAddr("192.0.2.9") {
		t.Fatalf("parseEchoReply = %v, %d, %v; want 192.0.2.9, 7, true", ip, seq, ok)
	}

	req := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{Seq: 7}}
	b, _ = req.Marshal(nil)
	if _, _, ok := dg.parseEchoReply(b, &net.UDPAddr{IP: net.ParseIP("192.0.2.9")}); ok {
		t.Error("an echo request must not count as a reply")
	}
}

// Concurrent pings share one socket; each must get its own answer. Skipped where
// the unprivileged ICMP socket is unavailable.
func TestConcurrentPingsLoopback(t *testing.T) {
	p, err := newICMPPinger(netip.Addr{})
	if err != nil {
		t.Skipf("unprivileged ICMP unavailable: %v", err)
	}
	defer p.Close()

	lo := netip.MustParseAddr("127.0.0.1")
	if ok, _ := p.ping(context.Background(), newSender(nil), lo, time.Second); !ok {
		t.Skip("loopback does not answer echo here")
	}

	const n = 32
	var wg sync.WaitGroup
	results := make([]bool, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], _ = p.ping(context.Background(), newSender(nil), lo, 2*time.Second)
		}()
	}
	wg.Wait()
	for i, ok := range results {
		if !ok {
			t.Errorf("ping %d lost its reply", i)
		}
	}
	p.mu.Lock()
	left := len(p.waiters)
	p.mu.Unlock()
	if left != 0 {
		t.Errorf("%d waiters leaked", left)
	}
}

// fakeICMP stands in for a socket: writes are recorded, reads come from replies.
type fakeICMP struct {
	sent    chan []byte
	replies chan []byte
	closed  chan struct{}
	once    sync.Once
}

func newFakeICMP() *fakeICMP {
	return &fakeICMP{sent: make(chan []byte, 8), replies: make(chan []byte, 8), closed: make(chan struct{})}
}

func (f *fakeICMP) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case r := <-f.replies:
		return copy(b, r), &net.IPAddr{IP: net.ParseIP("192.0.2.9")}, nil
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *fakeICMP) WriteTo(b []byte, _ net.Addr) (int, error) {
	f.sent <- append([]byte(nil), b...)
	return len(b), nil
}

func (f *fakeICMP) Close() error { f.once.Do(func() { close(f.closed) }); return nil }

// stubListen makes the datagram socket fail the way it does on Linux outside
// ping_group_range, and hands out conn for the raw socket (or fails it too).
func stubListen(t *testing.T, conn icmpConn, rawErr error) *[]string {
	t.Helper()
	var tried []string
	orig := listenICMP
	listenICMP = func(network, _ string) (icmpConn, error) {
		tried = append(tried, network)
		if network == "udp4" {
			return nil, syscall.EACCES
		}
		if rawErr != nil {
			return nil, rawErr
		}
		return conn, nil
	}
	t.Cleanup(func() { listenICMP = orig })
	return &tried
}

// A refused datagram socket falls back to raw; both refused is an error.
func TestICMPFallsBackToRawSocket(t *testing.T) {
	fake := newFakeICMP()
	tried := stubListen(t, fake, nil)
	p, err := newICMPPinger(netip.Addr{})
	if err != nil {
		t.Fatalf("fallback failed: %v", err)
	}
	defer p.Close()
	if p.mode != icmpRaw || len(*tried) != 2 || (*tried)[0] != "udp4" || (*tried)[1] != "ip4:icmp" {
		t.Errorf("mode = %v after trying %v, want raw after udp4 then ip4:icmp", p.mode, *tried)
	}

	stubListen(t, nil, syscall.EPERM)
	if _, err := newICMPPinger(netip.Addr{}); !errors.Is(err, syscall.EPERM) {
		t.Errorf("both sockets refused: err = %v, want the raw socket's EPERM", err)
	}
}

// On a raw socket every echo reply on the host arrives. One carrying another
// process's ID must not satisfy a ping, even from the right peer with the
// right sequence; one carrying ours must.
func TestRawICMPIgnoresForeignEchoID(t *testing.T) {
	fake := newFakeICMP()
	stubListen(t, fake, nil)
	p, err := newICMPPinger(netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	target := netip.MustParseAddr("192.0.2.9")

	reply := func(id int) {
		req, err := icmp.ParseMessage(1, <-fake.sent)
		if err != nil {
			t.Error(err)
			return
		}
		echo := req.Body.(*icmp.Echo)
		if echo.ID != p.id {
			t.Errorf("request ID = %d, want the pinger's own %d", echo.ID, p.id)
		}
		m := icmp.Message{Type: ipv4.ICMPTypeEchoReply, Body: &icmp.Echo{ID: id, Seq: echo.Seq, Data: echo.Data}}
		b, _ := m.Marshal(nil)
		fake.replies <- b
	}

	go reply(p.id ^ 0x5a5a)
	if ok, _ := p.ping(context.Background(), newSender(nil), target, 200*time.Millisecond); ok {
		t.Error("a reply with a foreign echo ID counted as ours")
	}
	go reply(p.id)
	if ok, _ := p.ping(context.Background(), newSender(nil), target, 2*time.Second); !ok {
		t.Error("a reply with our echo ID was not accepted")
	}
}
