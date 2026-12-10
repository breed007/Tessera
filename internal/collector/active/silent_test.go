package active

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/decoy"
	"github.com/breed007/Tessera/internal/observation"
)

func TestDecoyHTTPPortsMatchTheProber(t *testing.T) {
	if !maps.Equal(decoy.HTTPPorts, httpPorts) {
		t.Errorf("decoy.HTTPPorts %v and the prober's httpPorts %v have drifted", decoy.HTTPPorts, httpPorts)
	}
}

type recordingAppender struct {
	mu  sync.Mutex
	obs []observation.Observation
}

func (r *recordingAppender) Append(_ context.Context, o observation.Observation) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.obs = append(r.obs, o)
	return int64(len(r.obs)), nil
}

func (r *recordingAppender) silent() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, o := range r.obs {
		if o.Attribute == observation.AttrSilentService {
			out = append(out, o.Value)
		}
	}
	return out
}

// Silence is recorded only where it is evidence: the banner grab ran (banners
// on) on a port where a real service must answer (22, HTTP). Client-first
// ports stay unrecorded, and with banners off nothing is recorded at all.
func TestSilenceIsRecordedOnlyAsPositiveEvidence(t *testing.T) {
	for _, banners := range []bool{true, false} {
		w := newWire()
		p := NewProber(Config{
			TCPPorts: []int{22, 80, 443, 445}, TCP: true, Banners: banners, MaxProbesPerSec: 100000,
		}.WithTechniques(), nil)
		p.bannerTimeout = 10 * time.Millisecond
		w.attach(p.send) // every port accepts and never answers
		rec := &recordingAppender{}
		p.probeHost(context.Background(), netip.MustParseAddr("192.0.2.90"), observation.NewSink("active", rec))
		got := rec.silent()
		if banners && (len(got) != 2 || got[0] != "tcp/22" || got[1] != "tcp/80") {
			t.Errorf("banners on: silent = %v, want [tcp/22 tcp/80]", got)
		}
		if !banners && len(got) != 0 {
			t.Errorf("banners off: silent = %v, want none", got)
		}
	}
}

// An HTTP server that answers without a Server header is not silent.
func TestHTTPAnswerWithoutServerHeaderIsNotSilent(t *testing.T) {
	srv, cli := net.Pipe()
	defer cli.Close()
	go func() {
		buf := make([]byte, 256)
		_, _ = srv.Read(buf)
		_, _ = srv.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n"))
		_ = srv.Close()
	}()
	banner, silent := readBanner(cli, 80, time.Second)
	if banner != "" || silent {
		t.Errorf("banner=%q silent=%v, want no banner and not silent", banner, silent)
	}
}
