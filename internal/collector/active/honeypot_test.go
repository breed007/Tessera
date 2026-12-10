package active

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/exclusion"
)

// syncStore is an exclusion store a controller sync can write to.
type syncStore struct {
	mu   sync.Mutex
	rows []entity.Exclusion
}

func (s *syncStore) ListExclusions(context.Context) ([]entity.Exclusion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]entity.Exclusion(nil), s.rows...), nil
}
func (s *syncStore) SetExclusionResolved(context.Context, int64, []string, time.Time) error {
	return nil
}
func (s *syncStore) LoadEntities(context.Context) (entity.Snapshot, error) {
	return entity.Snapshot{}, nil
}
func (s *syncStore) AddExclusion(_ context.Context, e entity.Exclusion) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e.ID = int64(len(s.rows) + 1)
	s.rows = append(s.rows, e)
	return e.ID, nil
}
func (s *syncStore) DeleteExclusion(context.Context, int64) error        { return nil }
func (s *syncStore) Audit(context.Context, string, string, string) error { return nil }

// The E3 guarantee end to end at the prober: the first sweep waits for the
// controller's honeypot sync, and with every technique on, the declared
// honeypot receives zero packets across the full sweep while its neighbors
// are probed.
func TestControllerHoneypotGetsNoPacketsOnTheFirstSweep(t *testing.T) {
	honeypot := netip.MustParseAddr("192.0.2.7")
	st := &syncStore{}
	reg := exclusion.New(st, nil)
	gate := make(chan struct{})

	w := newWire()
	p := NewProber(Config{
		Subnets: []string{"192.0.2.0/29"}, Guard: reg, StartGate: gate, StartGateTimeout: time.Minute,
		TCPPorts: []int{22, 80, 443, 2222, 445, 3389, 8006, 62078}, UDPPorts: []int{161},
		ICMP: true, TCP: true, UDP: true, Banners: true, ReverseDNS: true, SNMP: true, SNMPCommunities: []string{"public"},
		MDNS: true, Media: true, NTLM: true, Proxmox: true, ESPHome: true, TCPBehavioral: true, ThoroughWake: true,
		MaxProbesPerSec: 100000,
	}.WithTechniques(), nil)
	p.icmpTimeout, p.mdnsTimeout, p.snmpTimeout, p.udpTimeout = time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond
	w.attach(p.send)
	p.pinger = w.pinger()
	defer p.pinger.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		if p.waitStartGate(context.Background()) {
			p.sweep(context.Background(), discardSink())
		}
	}()

	// Nothing may leave before the controller has answered.
	time.Sleep(50 * time.Millisecond)
	if n := w.total(); n != 0 {
		t.Fatalf("%d send(s) before the controller's first poll", n)
	}
	if err := reg.SyncController(context.Background(), st, "unifi",
		[]exclusion.ControllerTarget{{Addr: honeypot, Reason: "honeypot"}}); err != nil {
		t.Fatal(err)
	}
	close(gate)
	<-done

	if n := w.count(honeypot); n != 0 {
		t.Errorf("the controller-declared honeypot received %d send(s)", n)
	}
	if w.count(netip.MustParseAddr("192.0.2.6")) == 0 {
		t.Error("the honeypot's neighbor was never probed; the sweep did not run")
	}
}

// An unreachable controller delays the first sweep by the bound, not forever.
func TestStartGateIsBounded(t *testing.T) {
	p := NewProber(Config{StartGate: make(chan struct{}), StartGateTimeout: 20 * time.Millisecond}, nil)
	start := time.Now()
	if !p.waitStartGate(context.Background()) {
		t.Fatal("the gate gave up without the context ending")
	}
	if time.Since(start) > 5*time.Second {
		t.Error("the gate did not honor its bound")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p = NewProber(Config{StartGate: make(chan struct{}), StartGateTimeout: time.Hour}, nil)
	if p.waitStartGate(ctx) {
		t.Error("a canceled context still started the sweep")
	}
}
