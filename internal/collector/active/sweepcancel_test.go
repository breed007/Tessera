package active

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/collector"
)

// A sweep cut short by shutdown is logged as canceled with how far it got,
// never as complete, and is not reported as a cycle: its partial live count
// would read as a collapse on the next start.
func TestSweepCanceledIsNotComplete(t *testing.T) {
	var mu sync.Mutex
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	}), nil))

	w := newWire()
	p := NewProber(Config{
		Subnets: []string{"192.0.2.0/24"}, TCPPorts: []int{22}, TCP: true,
		MaxProbesPerSec: 100000,
	}.WithTechniques(), log)
	p.concurrency = 1
	w.attach(p.send)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dial := p.send.dialFn
	p.send.dialFn = func(c context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
		cancel() // shutdown arrives during the first probe
		return dial(c, d, network, address)
	}

	cycles := 0
	p.SetCycleObserver(func(string, collector.Cycle) { cycles++ })

	done := make(chan struct{})
	go func() { p.sweep(ctx, discardSink()); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("canceled sweep did not return")
	}

	mu.Lock()
	out := buf.String()
	mu.Unlock()
	if strings.Contains(out, "active sweep complete") {
		t.Errorf("canceled sweep logged as complete: %q", out)
	}
	if !strings.Contains(out, "active sweep canceled") || !strings.Contains(out, "targets=254") || strings.Contains(out, "probed=254") {
		t.Errorf("canceled sweep not logged with partial progress: %q", out)
	}
	if cycles != 0 {
		t.Errorf("canceled sweep reported %d cycles, want 0", cycles)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
