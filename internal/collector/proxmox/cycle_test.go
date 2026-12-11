package proxmox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/observation"
)

type nopAppender struct{}

func (nopAppender) Append(context.Context, observation.Observation) (int64, error) { return 1, nil }

// One node down is a partial read: the poll reports the devices that node's
// guests returned last time as unread, and the guests on the healthy node are
// vouched for as usual (2.0 E6). Before one full read there is nothing to
// name, so the same failure is a failed cycle.
func TestOneNodeDownHoldsOnlyItsGuests(t *testing.T) {
	var down, migrated atomic.Bool
	down.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/api2/json")
		switch {
		case p == "/nodes":
			w.Write([]byte(`{"data":[{"node":"pve1"},{"node":"pve2"}]}`))
		case strings.HasPrefix(p, "/nodes/pve2/") && down.Load():
			http.Error(w, "node offline", http.StatusServiceUnavailable)
		case p == "/nodes/pve1/qemu" && migrated.Load():
			w.Write([]byte(`{"data":[{"vmid":101,"name":"a"},{"vmid":201,"name":"b"}]}`))
		case p == "/nodes/pve1/qemu":
			w.Write([]byte(`{"data":[{"vmid":101,"name":"a"}]}`))
		case p == "/nodes/pve1/qemu/201/config":
			w.Write([]byte(`{"data":{"net0":"virtio=02:00:00:00:E6:02,bridge=vmbr0"}}`))
		case p == "/nodes/pve2/qemu":
			w.Write([]byte(`{"data":[{"vmid":201,"name":"b"},{"vmid":202,"name":"c"}]}`))
		case strings.HasSuffix(p, "/lxc"):
			w.Write([]byte(`{"data":[]}`))
		case p == "/nodes/pve1/qemu/101/config":
			w.Write([]byte(`{"data":{"net0":"virtio=02:00:00:00:e6:01,bridge=vmbr0"}}`))
		case p == "/nodes/pve2/qemu/201/config":
			w.Write([]byte(`{"data":{"net0":"virtio=02:00:00:00:E6:02,bridge=vmbr0"}}`))
		case p == "/nodes/pve2/qemu/202/config":
			w.Write([]byte(`{"data":{"net0":"virtio=02:00:00:00:e6:03,bridge=vmbr0"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := NewPoller("proxmox", Config{BaseURL: srv.URL, Auth: Auth{Token: "t"}}, 0, nil)
	var got []collector.Cycle
	p.SetCycleObserver(func(_ string, c collector.Cycle) { got = append(got, c) })
	sink := observation.NewSink("proxmox", nopAppender{})
	poll := func() collector.Cycle {
		t.Helper()
		_ = p.pollOnce(context.Background(), sink)
		return got[len(got)-1]
	}

	if c := poll(); c.Err == nil || c.Partial {
		t.Fatalf("node down before any full read: %+v, want a failed cycle", c)
	}
	down.Store(false)
	if c := poll(); c.Err != nil || c.Devices != 3 {
		t.Fatalf("full read: %+v, want three guests", c)
	}
	down.Store(true)
	c := poll()
	if c.Err == nil || !c.Partial || c.Devices != 3 || !slices.Equal(c.Unread, []string{"02:00:00:00:e6:02", "02:00:00:00:e6:03"}) {
		t.Fatalf("node down after a full read: %+v, want a partial read of 3 holding the two guests on the node that is down", c)
	}
	// Guest 201 is migrated to the healthy node while the other is down. It
	// is read there, so it counts once and is not held (2.0 B1).
	migrated.Store(true)
	c = poll()
	if c.Err == nil || !c.Partial || c.Devices != 3 || !slices.Equal(c.Unread, []string{"02:00:00:00:e6:03"}) {
		t.Fatalf("after a migration off the node that is down: %+v, want a partial read of 3 holding only the guest left there", c)
	}
}
