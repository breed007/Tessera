package api

import (
	"net/http"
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
