package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// TestPreferences pins the per-user preferences contract (docs/spec-2.0.md,
// "Interface data needs"): GET /api/v1/me carries a complete set, defaults
// first; PUT /api/v1/me/preferences changes only the caller's own, from any
// role; values outside the allowed words are refused; tokens, which have no
// account, cannot save; and every save is audited.
func TestPreferences(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(filepath.Join(t.TempDir(), "prefs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	accounts := account.NewManager(st)
	cipher, _ := secret.New(secret.GenerateKey())
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: accounts,
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st,
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)

	for _, u := range []struct {
		name string
		role account.Role
	}{{"ada", account.RoleViewer}, {"grace", account.RoleOperator}, {"root2", account.RoleAdmin}} {
		if err := accounts.CreateUser(ctx, "seed", u.name, u.name+"-pass-123", u.role); err != nil {
			t.Fatal(err)
		}
	}
	session := func(name string) string {
		tok, _, err := accounts.Login(ctx, name, name+"-pass-123")
		if err != nil {
			t.Fatalf("login %s: %v", name, err)
		}
		return tok
	}
	ada, grace := session("ada"), session("grace")

	type prefs struct {
		Appearance string  `json:"appearance"`
		TextSize   string  `json:"text_size"`
		Density    string  `json:"density"`
		UpdatedAt  *string `json:"updated_at"`
	}
	do := func(cookie, bearer, method, path, body string) (int, []byte) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	me := func(cookie string) prefs {
		code, body := do(cookie, "", http.MethodGet, "/api/v1/me", "")
		if code != 200 {
			t.Fatalf("GET /api/v1/me → %d %s", code, body)
		}
		var out struct {
			Preferences prefs `json:"preferences"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out.Preferences
	}

	// A user who has never chosen gets the full default set, marked unsaved.
	if p := me(ada); p.Appearance != "system" || p.TextSize != "default" || p.Density != "comfortable" || p.UpdatedAt != nil {
		t.Fatalf("defaults = %+v, want system/default/comfortable with no updated_at", p)
	}

	// A viewer may change its own preferences; a partial body leaves the rest.
	code, body := do(ada, "", http.MethodPut, "/api/v1/me/preferences", `{"appearance":"dark"}`)
	if code != 200 {
		t.Fatalf("viewer PUT → %d %s", code, body)
	}
	if p := me(ada); p.Appearance != "dark" || p.TextSize != "default" || p.Density != "comfortable" || p.UpdatedAt == nil {
		t.Fatalf("after PUT = %+v, want dark/default/comfortable with updated_at", p)
	}
	if code, body := do(ada, "", http.MethodPut, "/api/v1/me/preferences", `{"text_size":"large","density":"compact"}`); code != 200 {
		t.Fatalf("second PUT → %d %s", code, body)
	}
	if p := me(ada); p.Appearance != "dark" || p.TextSize != "large" || p.Density != "compact" {
		t.Fatalf("after second PUT = %+v, want dark/large/compact", p)
	}
	// Saving what is already saved succeeds but changes nothing; the audit
	// count below proves it was not recorded as a change.
	if code, body := do(ada, "", http.MethodPut, "/api/v1/me/preferences", `{"density":"compact"}`); code != 200 {
		t.Fatalf("unchanged PUT → %d %s", code, body)
	}

	// Another user's preferences are untouched.
	if p := me(grace); p.Appearance != "system" || p.UpdatedAt != nil {
		t.Fatalf("grace = %+v, want untouched defaults", p)
	}

	// Values outside the allowed words, unknown fields and bad JSON are refused,
	// and a refused request changes nothing.
	for _, bad := range []string{
		`{"appearance":"sepia"}`, `{"text_size":"huge"}`, `{"density":"cozy"}`,
		`{"appearance":"DARK"}`, `{"theme":"dark"}`, `{"appearance":1}`, `not json`,
		// Nothing to change: refused rather than stamping the defaults as chosen.
		`{}`, `null`,
		// Trailing data after the object.
		`{"appearance":"dark"} {"appearance":"light"}`, `{"appearance":"dark"}x`,
	} {
		if code, _ := do(grace, "", http.MethodPut, "/api/v1/me/preferences", bad); code != http.StatusBadRequest {
			t.Errorf("PUT %s → %d, want 400", bad, code)
		}
	}
	if p := me(grace); p.Appearance != "system" || p.UpdatedAt != nil {
		t.Fatalf("grace after refused PUTs = %+v, want untouched defaults", p)
	}

	// An API token has no account: it reads defaults and cannot save.
	if code, _ := do("", testToken, http.MethodPut, "/api/v1/me/preferences", `{"appearance":"dark"}`); code != http.StatusForbidden {
		t.Errorf("token PUT → %d, want 403", code)
	}
	code, body = do("", testToken, http.MethodGet, "/api/v1/me", "")
	if code != 200 || !strings.Contains(string(body), `"appearance":"system"`) {
		t.Errorf("token GET /me → %d %s, want defaults", code, body)
	}

	// The endpoints are documented for API consumers.
	code, body = do("", "", http.MethodGet, "/api/openapi.json", "")
	if code != 200 || !strings.Contains(string(body), `"/me/preferences"`) || !strings.Contains(string(body), `"/me"`) {
		t.Errorf("openapi.json → %d, want /me and /me/preferences documented", code)
	}

	// Signed out: no access at all.
	if code, _ := do("", "", http.MethodPut, "/api/v1/me/preferences", `{"appearance":"dark"}`); code != http.StatusUnauthorized {
		t.Errorf("anonymous PUT → %d, want 401", code)
	}

	// The UI document carries a saved choice to the first paint in the
	// tessera_prefs cookie: set for a session with saved preferences, absent
	// for one without, and cleared for anyone else holding an old one.
	page := func(session, prefs string) (string, bool) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
		if session != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
		}
		if prefs != "" {
			req.AddCookie(&http.Cookie{Name: prefsCookie, Value: prefs})
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == prefsCookie {
				return c.Value, c.MaxAge < 0
			}
		}
		return "", false
	}
	if v, _ := page(ada, ""); v != "dark.large.compact" {
		t.Errorf("page for ada: tessera_prefs %q, want dark.large.compact", v)
	}
	if v, cleared := page(grace, ""); v != "" || cleared {
		t.Errorf("page for grace (nothing saved): tessera_prefs %q cleared=%v, want none", v, cleared)
	}
	if _, cleared := page("", "dark.large.compact"); !cleared {
		t.Error("signed-out page with an old tessera_prefs: want it cleared")
	}

	// Saves are audited against the user who made them.
	entries, _ := accounts.ListAudit(ctx, 50)
	n := 0
	for _, e := range entries {
		if e.Action == "user.preferences" {
			if e.Username != "ada" {
				t.Errorf("preferences audit by %q, want ada", e.Username)
			}
			n++
		}
	}
	if n != 2 {
		t.Errorf("preferences audit entries = %d, want 2 (one per successful save)", n)
	}

	// Deleting the account removes its preferences with it.
	users, _ := accounts.ListUsers(ctx)
	var adaID int64
	for _, u := range users {
		if u.Username == "ada" {
			adaID = u.ID
		}
	}
	if err := accounts.DeleteUser(ctx, "root2", adaID); err != nil {
		t.Fatal(err)
	}
	if _, found, err := st.UserPreferences(ctx, adaID); err != nil || found {
		t.Errorf("preferences after delete: found=%v err=%v, want gone", found, err)
	}
}
