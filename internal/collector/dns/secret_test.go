package dns

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/redact/redacttest"
)

const secret = "ZZSECRETTOKEN"

// A DNS server's token or password never leaves the collector in an error:
// not in its status, the log, the health tracker or the change history,
// whichever dialect and however the request fails (2.0 U6).
func TestDNSSecretNeverInAnError(t *testing.T) {
	for _, base := range redacttest.FailingServers(t) {
		for _, cfg := range []Config{
			{ServerType: ServerTechnitium, ServerURL: base, ServerToken: secret},
			{ServerType: ServerPihole, ServerURL: base, ServerToken: secret},
			{ServerType: ServerAdGuard, ServerURL: base, ServerUser: "admin", ServerToken: secret},
			{ServerType: ServerAdGuard, ServerURL: redacttest.WithUserinfo(base, secret)},
			{ServerType: ServerTechnitium, ServerURL: redacttest.WithUserinfo(base, secret), ServerToken: secret},
		} {
			cfg.Interval = time.Hour
			r := redacttest.NewRig(t, "dns")
			c := New(cfg)
			c.SetCycleObserver(r.Observe)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c.runOnce(ctx, nil)
			_, err := c.serverRecords(ctx)
			cancel()
			if err == nil {
				t.Fatalf("%s %s: expected a failure", cfg.ServerType, base)
			}
			r.AssertClean(secret, c.Status().Err, err.Error())
		}
	}
}

// Pi-hole's session id travels in the X-FTL-SID header, not the URL.
func TestPiholeSessionIDInHeader(t *testing.T) {
	var sawQuery, sawHeader atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth":
			_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":"SID123"}}`))
		case "/api/config/dns/hosts":
			sawQuery.Store(strings.Contains(r.URL.RawQuery, "SID123"))
			sawHeader.Store(r.Header.Get("X-FTL-SID") == "SID123")
			_, _ = w.Write([]byte(`{"config":{"dns":{"hosts":["192.0.2.40 den-speaker"]}}}`))
		}
	}))
	defer srv.Close()
	c := New(Config{ServerType: ServerPihole, ServerURL: srv.URL, ServerToken: "pw"})
	recs, err := c.serverRecords(context.Background())
	if err != nil || len(recs) != 1 {
		t.Fatalf("records %v, err %v", recs, err)
	}
	if sawQuery.Load() || !sawHeader.Load() {
		t.Errorf("session id in query %v, in header %v; want header only", sawQuery.Load(), sawHeader.Load())
	}
}

// Technitium's token travels in the Authorization header and the form body,
// never in the URL.
func TestTechnitiumTokenOutOfTheURL(t *testing.T) {
	var inURL, missing atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.String(), "tok-1") {
			inURL.Add(1)
		}
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer tok-1" || r.PostFormValue("token") != "tok-1" {
			missing.Add(1)
		}
		switch r.URL.Path {
		case "/api/zones/list":
			_, _ = w.Write([]byte(`{"status":"ok","response":{"zones":[{"name":"home.example.test","type":"Primary"}]}}`))
		case "/api/zones/records/get":
			_, _ = w.Write([]byte(`{"status":"ok","response":{"records":[{"name":"nas.home.example.test","type":"A","rData":{"ipAddress":"192.0.2.60"}}]}}`))
		}
	}))
	defer srv.Close()
	c := New(Config{ServerType: ServerTechnitium, ServerURL: srv.URL, ServerToken: "tok-1"})
	recs, err := c.serverRecords(context.Background())
	if err != nil || len(recs) != 1 {
		t.Fatalf("records %v, err %v", recs, err)
	}
	if inURL.Load() != 0 || missing.Load() != 0 {
		t.Errorf("token in the URL %d times, missing from header or body %d times", inURL.Load(), missing.Load())
	}
}
