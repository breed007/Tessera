package active

import (
	"context"
	"net"
	"net/netip"
	"sync"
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
	ip, seq, ok := parseEchoReply(b, &net.UDPAddr{IP: net.ParseIP("192.0.2.9")})
	if !ok || seq != 7 || ip != netip.MustParseAddr("192.0.2.9") {
		t.Fatalf("parseEchoReply = %v, %d, %v; want 192.0.2.9, 7, true", ip, seq, ok)
	}

	req := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{Seq: 7}}
	b, _ = req.Marshal(nil)
	if _, _, ok := parseEchoReply(b, &net.UDPAddr{IP: net.ParseIP("192.0.2.9")}); ok {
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
	if ok, _ := p.ping(context.Background(), lo, time.Second); !ok {
		t.Skip("loopback does not answer echo here")
	}

	const n = 32
	var wg sync.WaitGroup
	results := make([]bool, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], _ = p.ping(context.Background(), lo, 2*time.Second)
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
