package unifi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/observation"
)

// A poll reports its device count (clients plus the controller's own devices)
// for the collapse warning, and a poll whose client read failed reports
// nothing: that is an unreachable controller, not a small one.
func TestPollReportsItsDeviceCount(t *testing.T) {
	clientsOK := true
	mux := http.NewServeMux()
	ok := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":` + body + `}`))
		}
	}
	mux.HandleFunc("/api/s/default/rest/setting", ok(`[]`))
	mux.HandleFunc("/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		if !clientsOK {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		ok(`[{"mac":"02:00:00:00:e6:21","ip":"192.0.2.21"},{"mac":"02:00:00:00:e6:22","ip":"192.0.2.22"},{"mac":"02:00:00:00:e6:23","ip":"192.0.2.23"}]`)(w, r)
	})
	mux.HandleFunc("/api/s/default/stat/device", ok(`[{"mac":"02:00:00:00:e6:24","ip":"192.0.2.24","type":"uap"}]`))
	mux.HandleFunc("/api/s/default/rest/networkconf", ok(`[]`))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p, err := NewPoller(Config{BaseURL: srv.URL, Auth: Auth{APIKey: "test"}}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []int
	failed := 0
	p.SetCycleObserver(func(name string, c collector.Cycle) {
		if name != "unifi" {
			t.Errorf("cycle reported as %q", name)
		}
		if c.Err != nil {
			failed++
			return
		}
		got = append(got, c.Devices)
	})
	sink := observation.NewSink("unifi", &countingAppender{sync: &recordingSync{}})
	_ = p.pollOnce(context.Background(), sink)
	clientsOK = false
	_ = p.pollOnce(context.Background(), sink)
	if len(got) != 1 || got[0] != 4 || failed != 1 {
		t.Fatalf("cycles reported = %v and %d failed, want one cycle of 4 devices and one failed cycle", got, failed)
	}
}
