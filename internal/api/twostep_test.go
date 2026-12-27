package api

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

func jarClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar}
}

func getStatus(t *testing.T, c *http.Client, url string) int {
	t.Helper()
	r, err := c.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	return r.StatusCode
}

// An administrator part way through signing in (password right, no code
// yet) holds only the challenge cookie, and it opens no route: not the
// inventory, not Settings, not their own account.
func TestHalfFinishedSignInReachesNothing(t *testing.T) {
	ts := authServer(t)
	c := jarClient()
	code, first := postJSON(t, c, ts.URL+"/api/login", map[string]string{"username": "admin", "password": "adminpass1"})
	if code != 200 || first["second_step"] != "enroll" || first["role"] != nil {
		t.Fatalf("password step → %d %v, want the enroll step and no role", code, first)
	}
	var challenge string
	for _, ck := range c.Jar.Cookies(mustURL(ts.URL + "/api/login")) {
		if ck.Name == sessionCookie {
			t.Fatal("the password step set a session cookie")
		}
		if ck.Name == challengeCookie {
			challenge = ck.Value
		}
	}
	if challenge == "" {
		t.Fatal("no challenge cookie")
	}
	for _, path := range []string{"/api/me", "/api/hosts", "/api/settings", "/api/users", "/api/backup", "/api/v1/summary", "/api/tokens"} {
		if got := getStatus(t, c, ts.URL+path); got != 401 {
			t.Errorf("GET %s mid sign-in → %d, want 401", path, got)
		}
	}
	for _, path := range []string{"/api/me/password", "/api/me/two-step/disable", "/api/restore", "/api/users"} {
		if got, _ := postJSON(t, c, ts.URL+path, map[string]any{}); got != 401 {
			t.Errorf("POST %s mid sign-in → %d, want 401", path, got)
		}
	}
	// The challenge value is no session either.
	if code, _ := u7Do(t, ts, "", challenge, "GET", "/api/me", nil); code != 401 {
		t.Errorf("challenge token sent as the session cookie → %d", code)
	}
	// And the code step is closed to an account that has to enroll.
	if code, out := postJSON(t, c, ts.URL+"/api/login/code", map[string]string{"code": "123456"}); code != 401 || out["reason"] != "expired" {
		t.Errorf("code step on an enroll challenge → %d %v", code, out)
	}
}

// The whole first sign-in of an administrator over HTTP: the QR code is
// drawn locally as inline SVG, the secret is never shown again, and the
// session comes only after the first code.
func TestAdminEnrollsOverHTTP(t *testing.T) {
	ts := authServer(t)
	c := jarClient()
	_, first := postJSON(t, c, ts.URL+"/api/login", map[string]string{"username": "admin", "password": "adminpass1"})
	if first["second_step"] != "enroll" {
		t.Fatalf("password step → %v", first)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/api/login/enroll", strings.NewReader("{}"))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("enrollment answer Cache-Control %q, want no-store", cc)
	}
	code, e := postJSON(t, c, ts.URL+"/api/login/enroll", map[string]any{})
	sec, _ := e["secret"].(string)
	svg, _ := e["qr_svg"].(string)
	if code != 200 || len(sec) != 32 || !strings.HasPrefix(svg, "<svg") || !strings.Contains(svg, `role="img"`) || strings.Contains(svg, "http") && !strings.Contains(svg, "http://www.w3.org/2000/svg") {
		t.Fatalf("enroll → %d %v", code, e)
	}
	if strings.Contains(svg, "<script") || strings.Contains(svg, "href") {
		t.Error("the QR SVG carries script or links")
	}
	if code, out := postJSON(t, c, ts.URL+"/api/login/enroll/confirm", map[string]string{"code": "000000"}); code != 401 || out["reason"] != "bad_code" {
		t.Errorf("wrong first code → %d %v", code, out)
	}
	if got := getStatus(t, c, ts.URL+"/api/me"); got != 401 {
		t.Errorf("/api/me after a wrong first code → %d", got)
	}
	code, done := postJSON(t, c, ts.URL+"/api/login/enroll/confirm", map[string]string{"code": nextCode(t, sec)})
	codes, _ := done["recovery_codes"].([]any)
	if code != 200 || done["role"] != "admin" || len(codes) != 10 {
		t.Fatalf("confirm → %d %v", code, done)
	}
	r, _ := c.Get(ts.URL + "/api/me")
	var me map[string]any
	_ = decodeJSON(r, &me)
	ts2, _ := me["two_step"].(map[string]any)
	if r.StatusCode != 200 || ts2["enabled"] != true || ts2["required"] != true {
		t.Errorf("/api/me after enrolling → %d %v", r.StatusCode, me)
	}
	// The secret appears in no later answer.
	for _, path := range []string{"/api/me", "/api/users", "/api/audit"} {
		r, _ := c.Get(ts.URL + path)
		body := readAll(r)
		if strings.Contains(body, sec) {
			t.Errorf("%s shows the authenticator secret", path)
		}
	}
	r, _ = c.Get(ts.URL + "/api/users")
	if body := readAll(r); !strings.Contains(body, `"two_step":true`) || !strings.Contains(body, `"two_step_state":"on"`) {
		t.Errorf("/api/users does not show who has it on: %s", body)
	}
}

// Wrong codes are throttled per address and per account, and a right
// password does not clear the count: a guesser who knows the password gets
// no fresh run of codes by signing in again.
func TestCodeStepIsThrottled(t *testing.T) {
	ts := authServer(t)
	loginClient(t, ts.URL, "admin", "adminpass1") // enrolls
	var last int
	for i := range 8 {
		c := jarClient()
		code, first := postJSON(t, c, ts.URL+"/api/login", map[string]string{"username": "admin", "password": "adminpass1"})
		if code == 429 {
			last = 429
			break
		}
		if first["second_step"] != "code" {
			t.Fatalf("sign-in %d → %d %v", i, code, first)
		}
		last, _ = postJSON(t, c, ts.URL+"/api/login/code", map[string]string{"code": "000000"})
	}
	if last != 429 {
		t.Fatalf("after repeated wrong codes the last answer was %d, want 429", last)
	}
}

// An administrator can reset another account's two-step sign-in, not their
// own (that goes through Your account), and no other role can.
func TestAdminResetsTwoStep(t *testing.T) {
	ts, st, accounts := u7Server(t)
	prepTwoStep(accounts)
	ctx := context.Background()
	for _, u := range []struct {
		name string
		role account.Role
	}{{"ada", account.RoleAdmin}, {"bea", account.RoleAdmin}, {"otto", account.RoleOperator}} {
		if err := accounts.CreateUser(ctx, "seed", u.name, "synthetic-pass-1", u.role); err != nil {
			t.Fatal(err)
		}
	}
	ada := signInFull(t, accounts, "ada", "synthetic-pass-1")
	bea := signInFull(t, accounts, "bea", "synthetic-pass-1")
	otto := signInFull(t, accounts, "otto", "synthetic-pass-1")
	adaU, _, _ := st.UserByName(ctx, "ada")
	beaU, _, _ := st.UserByName(ctx, "bea")

	if code, _ := u7Do(t, ts, "", otto, "POST", "/api/users/"+itoa(beaU.ID)+"/two-step/reset", map[string]any{}); code != 403 {
		t.Errorf("operator resetting → %d, want 403", code)
	}
	if code, _ := u7Do(t, ts, "", ada, "POST", "/api/users/"+itoa(adaU.ID)+"/two-step/reset", map[string]any{}); code != 400 {
		t.Errorf("resetting yourself here → %d, want 400", code)
	}
	if code, body := u7Do(t, ts, "", ada, "POST", "/api/users/"+itoa(beaU.ID)+"/two-step/reset", map[string]any{}); code != 200 {
		t.Fatalf("reset → %d %s", code, body)
	}
	if code, _ := u7Do(t, ts, "", bea, "GET", "/api/me", nil); code != 401 {
		t.Errorf("reset account's session → %d, want 401", code)
	}
	if res, _ := accounts.SignIn(ctx, "bea", "synthetic-pass-1"); res.Next != account.StepEnroll {
		t.Errorf("reset administrator's next sign-in → %+v, want enroll", res)
	}
	if code, _ := u7Do(t, ts, "", ada, "POST", "/api/users/99999/two-step/reset", map[string]any{}); code != 404 {
		t.Errorf("reset of a missing account → %d, want 404", code)
	}
}

// Operators turn it on and off from Your account; an administrator cannot
// turn it off. Each change asks for the password or a code.
func TestSelfServiceOverHTTP(t *testing.T) {
	ts, _, accounts := u7Server(t)
	prepTwoStep(accounts)
	ctx := context.Background()
	_ = accounts.CreateUser(ctx, "seed", "otto", "synthetic-pass-1", account.RoleOperator)
	_ = accounts.CreateUser(ctx, "seed", "ada", "synthetic-pass-1", account.RoleAdmin)
	otto := signInFull(t, accounts, "otto", "synthetic-pass-1")

	if code, body := u7Do(t, ts, "", otto, "POST", "/api/me/two-step/setup", map[string]string{"password": "wrong"}); code != 401 || !strings.Contains(body, "bad_proof") {
		t.Errorf("setup with a wrong password → %d %s", code, body)
	}
	code, body := u7Do(t, ts, "", otto, "POST", "/api/me/two-step/setup", map[string]string{"password": "synthetic-pass-1"})
	if code != 200 || !strings.Contains(body, "qr_svg") {
		t.Fatalf("setup → %d %s", code, body)
	}
	sec := jsonField(body, "secret")
	if code, body := u7Do(t, ts, "", otto, "POST", "/api/me/two-step/confirm", map[string]string{"code": nextCode(t, sec)}); code != 200 || !strings.Contains(body, "recovery_codes") {
		t.Fatalf("confirm → %d %s", code, body)
	}
	if code, body := u7Do(t, ts, "", otto, "POST", "/api/me/two-step/recovery-codes", map[string]string{"code": nextCode(t, sec)}); code != 200 || !strings.Contains(body, "recovery_codes") {
		t.Errorf("new recovery codes → %d %s", code, body)
	}
	if code, _ := u7Do(t, ts, "", otto, "POST", "/api/me/two-step/disable", map[string]string{"password": "synthetic-pass-1"}); code != 200 {
		t.Errorf("off → %d", code)
	}
	if code, _ := u7Do(t, ts, testToken, "", "POST", "/api/me/two-step/setup", map[string]string{"password": "x"}); code != 403 {
		t.Errorf("an API token setting up two-step → %d, want 403", code)
	}

	ada := signInFull(t, accounts, "ada", "synthetic-pass-1")
	if code, _ := u7Do(t, ts, "", ada, "POST", "/api/me/two-step/disable", map[string]string{"password": "synthetic-pass-1"}); code != 403 {
		t.Errorf("administrator turning it off → %d, want 403", code)
	}
}

// First-run setup creates the administrator and goes straight on to setting
// up the authenticator app; it never hands out a password-only session.
func TestFirstRunSetupGoesToEnrollment(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, "setup.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv := New(Options{ListenAddr: "127.0.0.1:0", Accounts: prepTwoStep(account.NewManager(st)), Store: st,
		FirstRun: true, EffectiveConfig: config.Default(), DataDir: dir})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	c := jarClient()
	code, out := postJSON(t, c, ts.URL+"/api/setup", map[string]string{"username": "ada", "password": "synthetic-pass-1"})
	if code != 200 || out["second_step"] != "enroll" {
		t.Fatalf("setup → %d %v, want the enroll step", code, out)
	}
	if got := getStatus(t, c, ts.URL+"/api/me"); got != 401 {
		t.Errorf("/api/me straight after setup → %d, want 401 until enrolled", got)
	}
	httpSecondStep(t, c, ts.URL, "ada", out)
	if got := getStatus(t, c, ts.URL+"/api/setup/networks"); got != 200 {
		t.Errorf("welcome step after enrolling → %d", got)
	}
}

// The second-step routes refuse a request from another origin, like every
// other write.
func TestSecondStepRefusesCrossOrigin(t *testing.T) {
	ts := authServer(t)
	for _, path := range []string{"/api/login/code", "/api/login/enroll", "/api/login/enroll/confirm", "/api/me/two-step/setup", "/api/users/1/two-step/reset"} {
		req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(`{"code":"123456"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://attacker.example.com")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("cross-origin POST %s → %d, want 403", path, resp.StatusCode)
		}
	}
}
