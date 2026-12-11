// Package redacttest checks that a collector's secret never leaves it in an
// error (2.0 U6). Each collector's test points it at a failing server with
// the secret in the URL, runs one cycle through a real health tracker on a
// real store, and calls Rig.AssertClean. Test code only.
package redacttest

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/health"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// FailingServers returns two base URLs that fail every request: one that
// accepts the connection and drops it, one that refuses it.
func FailingServers(t *testing.T) []string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		c, _, err := hj.Hijack()
		if err == nil {
			c.Close()
		}
	}))
	t.Cleanup(srv.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + ln.Addr().String()
	ln.Close()
	return []string{srv.URL, closed}
}

// WithUserinfo puts user:secret into a base URL.
func WithUserinfo(base, secret string) string {
	return strings.Replace(base, "://", "://admin:"+secret+"@", 1)
}

// Rig is a health tracker on a real store, logging to a buffer.
type Rig struct {
	T       *testing.T
	Store   *sqlite.Store
	Tracker *health.Tracker
	mu      sync.Mutex
	log     bytes.Buffer
	Logger  *slog.Logger
}

type lockedWriter struct{ r *Rig }

func (w lockedWriter) Write(p []byte) (int, error) {
	w.r.mu.Lock()
	defer w.r.mu.Unlock()
	return w.r.log.Write(p)
}

// NewRig opens a store and a tracker watching name.
func NewRig(t *testing.T, name string) *Rig {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "secret.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	r := &Rig{T: t, Store: st}
	r.Logger = slog.New(slog.NewTextHandler(lockedWriter{r}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	r.Tracker = health.New(st, health.Params{}, r.Logger)
	r.Tracker.Watch(name)
	if err := r.Tracker.Load(ctx); err != nil {
		t.Fatal(err)
	}
	r.Tracker.SetEventLog(st.AppendEvents)
	return r
}

// Observe is the collector's cycle observer.
func (r *Rig) Observe(name string, c collector.Cycle) { r.Tracker.Observe(name, c) }

// Log is everything logged so far.
func (r *Rig) Log() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.log.String()
}

// AssertClean fails the test if secret appears in any of texts (the
// collector's status, its returned error), the log, the tracker's view or
// the change history. It also fails if the cycle was never recorded as a
// failure, so a test that never reached the server cannot pass.
func (r *Rig) AssertClean(secret string, texts ...string) {
	r.T.Helper()
	for _, s := range texts {
		if strings.Contains(s, secret) {
			r.T.Errorf("secret in collector text: %q", s)
		}
	}
	if strings.Contains(r.Log(), secret) {
		r.T.Errorf("secret in the log:\n%s", r.Log())
	}
	failed := false
	for _, c := range r.Tracker.States() {
		if strings.Contains(c.Error+c.Reason, secret) {
			r.T.Errorf("secret in the tracker: %+v", c)
		}
		if c.Error != "" {
			failed = true
		}
	}
	if !failed {
		r.T.Error("the tracker recorded no failed cycle; the test did not exercise the error path")
	}
	evs, err := r.Store.ListEvents(context.Background(), entity.EventFilter{Limit: 1000})
	if err != nil {
		r.T.Fatal(err)
	}
	for _, e := range evs {
		if strings.Contains(e.Message+e.Old+e.New, secret) {
			r.T.Errorf("secret in the change history: %+v", e)
		}
	}
}
