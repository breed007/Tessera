package proxmox

import (
	"context"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/redact/redacttest"
)

// Credentials written into the base URL never leave the poller in an
// error: not in its status, the log, the health tracker or the change
// history (2.0 U6). The token itself travels in a header.
func TestProxmoxSecretNeverInAnError(t *testing.T) {
	const secret = "ZZSECRETPASS"
	for _, base := range redacttest.FailingServers(t) {
		for _, auth := range []Auth{{Token: "root@pam!ro=abc"}, {Username: "root@pam", Password: secret}} {
			r := redacttest.NewRig(t, "proxmox")
			p := NewPoller("proxmox", Config{BaseURL: redacttest.WithUserinfo(base, secret), Auth: auth}, time.Hour, r.Logger)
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
			r.AssertClean(secret, p.Status().Err)
		}
	}
}
