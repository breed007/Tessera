package api

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/redact/redacttest"
)

// testResult redacts on its own too, for a path whose client does not.
func TestTestResultRedacts(t *testing.T) {
	w := httptest.NewRecorder()
	testResult(w, "", errors.New(`Get "http://192.0.2.7/api?token=ZZSECRETRAW": EOF`))
	if strings.Contains(w.Body.String(), "ZZSECRETRAW") || !strings.Contains(w.Body.String(), "token=redacted") {
		t.Errorf("testResult wrote %s", w.Body.String())
	}
}

// An admin's connection test reports why it failed without echoing a
// credential from the URL it was given (2.0 U6).
func TestConnectionTestsNeverEchoASecret(t *testing.T) {
	const secret = "ZZSECRETTEST"
	h := newExclusionHarness(t)
	for _, base := range redacttest.FailingServers(t) {
		for _, c := range []struct {
			path string
			body map[string]any
		}{
			{"/api/v1/test/dns", map[string]any{"type": "technitium", "url": base, "token": secret}},
			{"/api/v1/test/dns", map[string]any{"type": "adguard", "url": redacttest.WithUserinfo(base, secret), "user": "admin", "token": "pw"}},
			{"/api/v1/test/unifi", map[string]any{"base_url": base + "/?token=" + secret, "api_key": "k"}},
			{"/api/v1/test/unifi", map[string]any{"base_url": redacttest.WithUserinfo(base, secret), "username": "admin", "password": "pw"}},
			{"/api/v1/test/proxmox", map[string]any{"base_url": base + "/?ticket=" + secret, "auth_mode": "token", "token": "root@pam!ro=abc"}},
			{"/api/v1/test/proxmox", map[string]any{"base_url": redacttest.WithUserinfo(base, secret), "auth_mode": "password", "username": "root@pam", "password": "pw"}},
		} {
			code, out := h.do(testToken, "POST", c.path, c.body)
			if code != 200 || !strings.Contains(out, `"ok":false`) {
				t.Errorf("%s %v → %d %s, want a failed test", c.path, c.body, code, out)
			}
			if strings.Contains(out, secret) {
				t.Errorf("%s echoes the secret: %s", c.path, out)
			}
		}
	}
}
