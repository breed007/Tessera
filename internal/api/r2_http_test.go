package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Deleting something that does not exist is a 404 on every DELETE route,
// not a success or a 400/500.
func TestDeleteOfAMissingIDIsNotFound(t *testing.T) {
	ts, _, _ := u7Server(t)
	for _, path := range []string{
		"/api/tokens/987654", "/api/users/987654", "/api/exclusions/987654", "/api/icons/no-such-icon",
	} {
		if code, body := u7Do(t, ts, testToken, "", "DELETE", path, nil); code != http.StatusNotFound {
			t.Errorf("DELETE %s → %d %s, want 404", path, code, body)
		}
	}
}

// API answers, the backup included, tell browsers and proxies not to keep
// them; the static UI is unaffected.
func TestAPIResponsesAreNotCached(t *testing.T) {
	ts, _, _ := u7Server(t)
	for _, path := range []string{"/api/settings", "/api/v1/hosts", "/api/backup", "/api/me"} {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s (%d) Cache-Control = %q, want no-store", path, resp.StatusCode, got)
		}
	}
	// Unauthenticated API answers are not cached either.
	resp, err := http.Get(ts.URL + "/api/settings")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("unauthenticated → %d, Cache-Control %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
}

// An unknown API path answers with a JSON 404 that is not cached, like the
// rest of the API, not with the static UI's plain-text 404.
func TestUnknownAPIPathIsAJSONNotFound(t *testing.T) {
	ts, _, _ := u7Server(t)
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, path := range []string{"/api", "/api/v1", "/api/no-such-route", "/api/v1/no-such-route", "/api/hosts/1/no-such-child"} {
		for _, method := range []string{"GET", "POST"} {
			req, _ := http.NewRequest(method, ts.URL+path, nil)
			req.Header.Set("Authorization", "Bearer "+testToken)
			resp, err := noRedirect.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var body map[string]string
			decErr := json.NewDecoder(resp.Body).Decode(&body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s %s → %d, want 404", method, path, resp.StatusCode)
			}
			if got := resp.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("%s %s Cache-Control = %q, want no-store", method, path, got)
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") || decErr != nil || body["error"] == "" {
				t.Errorf("%s %s → Content-Type %q, body %v (%v), want a JSON error", method, path, ct, body, decErr)
			}
		}
	}
	// Without a session, bare /api is refused like /api/, not answered.
	for _, path := range []string{"/api", "/api/"} {
		resp, err := noRedirect.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("unauthenticated GET %s → %d, want 401", path, resp.StatusCode)
		}
	}
	// The static UI still answers outside /api/.
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET / → %d, want 200", resp.StatusCode)
	}
}
