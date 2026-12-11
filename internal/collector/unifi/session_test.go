package unifi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// fakeSessionController issues a numbered session cookie at login and accepts
// only the newest one, so expire() ends the client's session the way a
// controller does every couple of hours.
type fakeSessionController struct {
	mu      sync.Mutex
	session int
	logins  int
}

func (f *fakeSessionController) expire() {
	f.mu.Lock()
	f.session++
	f.mu.Unlock()
}

func (f *fakeSessionController) server(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		f.logins++
		f.session++
		n := f.session
		f.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "unifises", Value: strconv.Itoa(n), Path: "/"})
	})
	data := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie("unifises")
			f.mu.Lock()
			valid := err == nil && c.Value == strconv.Itoa(f.session)
			f.mu.Unlock()
			if !valid {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"meta":{"rc":"ok"},"data":` + body + `}`))
		}
	}
	mux.HandleFunc("/api/s/default/stat/sta", data(`[{"mac":"02:00:00:00:e6:31","ip":"192.0.2.31"}]`))
	mux.HandleFunc("/api/s/default/stat/device", data(`[]`))
	mux.HandleFunc("/api/s/default/rest/networkconf", data(`[]`))
	mux.HandleFunc("/api/s/default/rest/setting", data(`[]`))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// A controller session that expires between requests is renewed: the client
// logs in again and retries the request once, on every endpoint (2.0 B2).
func TestExpiredSessionLogsInAgainAndRetries(t *testing.T) {
	f := &fakeSessionController{}
	srv := f.server(t)
	c, err := New(Config{BaseURL: srv.URL, Auth: Auth{Username: "bench", Password: "bench-pass"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	calls := map[string]func() error{
		"clients":   func() error { _, err := c.fetchClients(ctx); return err },
		"devices":   func() error { _, err := c.fetchDevices(ctx); return err },
		"networks":  func() error { _, err := c.fetchNetworks(ctx); return err },
		"honeypots": func() error { _, _, err := c.fetchHoneypots(ctx); return err },
	}
	for _, name := range []string{"clients", "devices", "networks", "honeypots"} {
		if err := calls[name](); err != nil {
			t.Fatalf("%s with a fresh session: %v", name, err)
		}
		f.expire()
		c.newPoll() // each expiry falls in a new poll
		if err := calls[name](); err != nil {
			t.Errorf("%s after the session expired: %v, want a new login and a retry", name, err)
		}
	}
	if f.logins != 5 {
		t.Errorf("%d logins, want 5 (the first and one per expiry)", f.logins)
	}
}

// A 401 the new login does not cure is reported, not retried forever.
func TestUnauthorizedAfterLoginIsAnError(t *testing.T) {
	mux := http.NewServeMux()
	logins := 0
	mux.HandleFunc("/api/login", func(http.ResponseWriter, *http.Request) { logins++ })
	mux.HandleFunc("/api/s/default/stat/sta", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, err := New(Config{BaseURL: srv.URL, Auth: Auth{Username: "bench", Password: "bench-pass"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.fetchClients(context.Background()); err == nil {
		t.Error("fetch succeeded against a controller that always answers 401")
	}
	if logins != 2 {
		t.Errorf("%d logins, want 2 (the first and one retry)", logins)
	}
}

// A wrong password costs one failed login a poll, not one per endpoint.
func TestFailedLoginEndsThePollsAttempts(t *testing.T) {
	mux := http.NewServeMux()
	logins := 0
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		logins++
		w.WriteHeader(http.StatusBadRequest)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p, err := NewPoller(Config{BaseURL: srv.URL, Auth: Auth{Username: "bench", Password: "wrong-pass"}}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	sink := observation.NewSink("unifi", &countingAppender{sync: &recordingSync{}})
	if err := p.pollOnce(context.Background(), sink); err == nil {
		t.Error("a poll with a refused login reported no error")
	}
	if logins != 1 {
		t.Errorf("first poll: %d logins, want 1", logins)
	}
	_ = p.pollOnce(context.Background(), sink)
	if logins != 2 {
		t.Errorf("after the second poll: %d logins, want 2", logins)
	}
}

// A controller that refuses even a fresh session costs one extra login a
// poll, not one per request.
func TestOneReloginPerPoll(t *testing.T) {
	mux := http.NewServeMux()
	logins := 0
	mux.HandleFunc("/api/login", func(http.ResponseWriter, *http.Request) { logins++ })
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	p, err := NewPoller(Config{BaseURL: srv.URL, Auth: Auth{Username: "bench", Password: "bench-pass"}}, time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	sink := observation.NewSink("unifi", &countingAppender{sync: &recordingSync{}})
	_ = p.pollOnce(context.Background(), sink)
	if logins != 2 {
		t.Errorf("first poll: %d logins, want 2 (the first and one retry)", logins)
	}
	_ = p.pollOnce(context.Background(), sink)
	if logins != 3 {
		t.Errorf("after the second poll: %d logins, want 3", logins)
	}
}
