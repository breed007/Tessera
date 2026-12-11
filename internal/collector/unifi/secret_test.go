package unifi

import (
	"context"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/redact/redacttest"
)

// Credentials written into the base URL, as userinfo or a query value,
// never leave the poller in an error: not in its status, its own log lines,
// the health tracker or the change history (2.0 U6). The API key and the
// password themselves travel in a header and a request body.
func TestUniFiSecretNeverInAnError(t *testing.T) {
	const secret = "ZZSECRETUNIFI"
	for _, base := range redacttest.FailingServers(t) {
		for _, u := range []string{redacttest.WithUserinfo(base, secret), base + "/?token=" + secret} {
			for _, auth := range []Auth{{APIKey: "key-1"}, {Username: "admin", Password: "pw"}} {
				r := redacttest.NewRig(t, "unifi")
				p, err := NewPoller(Config{BaseURL: u, Site: "default", Auth: auth}, time.Hour, r.Logger)
				if err != nil {
					t.Fatal(err)
				}
				p.SetCycleObserver(r.Observe)
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { _ = p.Run(ctx, nil); close(done) }()
				deadline := time.Now().Add(10 * time.Second)
				for p.Status().State != "error" && time.Now().Before(deadline) {
					time.Sleep(20 * time.Millisecond)
				}
				cancel()
				<-done
				_, testErr := Test(context.Background(), Config{BaseURL: u, Site: "default", Auth: auth})
				if testErr == nil {
					t.Fatalf("%s: the connection test should fail", u)
				}
				r.AssertClean(secret, p.Status().Err, testErr.Error())
			}
		}
	}
}
