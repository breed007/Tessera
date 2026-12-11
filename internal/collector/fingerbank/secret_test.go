package fingerbank

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/collector"
	"github.com/breed007/Tessera/internal/redact/redacttest"
)

// The API key travels in the query string, so the client's error quotes
// it; it never leaves the client: not in the error, the status, the log,
// the health tracker or the change history (2.0 U6).
func TestFingerbankKeyNeverInAnError(t *testing.T) {
	const secret = "ZZSECRETKEY"
	for _, base := range redacttest.FailingServers(t) {
		r := redacttest.NewRig(t, "fingerbank")
		c := &client{http: &http.Client{Timeout: 3 * time.Second}, endpoint: base + "/api/v2/combinations/interrogate", key: secret}
		_, err := c.interrogate(context.Background(), Signature{MAC: "00:00:5e:00:53:31"})
		if err == nil {
			t.Fatalf("%s: expected a failure", base)
		}
		r.Logger.Debug("fingerbank classify deferred", "err", err)
		h := collector.NewHealth("fingerbank", "mode=api")
		h.SetCycleObserver(r.Observe)
		h.Failure(err)
		h.CycleFailed(err)
		r.AssertClean(secret, err.Error(), h.Status().Err)
	}
}
