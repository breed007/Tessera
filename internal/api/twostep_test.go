package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/bcrypt"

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
// turn it off. Turning it on asks for the password, later changes for a code.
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
	if code, body := u7Do(t, ts, "", otto, "POST", "/api/me/two-step/disable", map[string]string{"password": "synthetic-pass-1"}); code != 401 || !strings.Contains(body, "bad_proof") {
		t.Errorf("off with the password alone while it is on → %d %s, want 401", code, body)
	}
	if code, _ := u7Do(t, ts, "", otto, "POST", "/api/me/two-step/disable", map[string]string{"code": nextCode(t, sec)}); code != 200 {
		t.Errorf("off with a code → %d", code)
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

// Each attempt is counted before it is judged, so a parallel burst gets no
// more tries than a patient guesser: five free, then one per lockout.
func TestReserveIsAtomicUnderABurst(t *testing.T) {
	th := newLoginThrottle()
	acct := newLoginThrottle()
	var wg sync.WaitGroup
	var through atomic.Int64
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if reserve(throttleKey{th, "192.0.2.7"}, throttleKey{acct, "user:1"}) == 0 {
				through.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := through.Load(); n != loginFreeFailures+1 {
		t.Errorf("%d of 200 parallel attempts were let through, want %d", n, loginFreeFailures+1)
	}
}

// A refunded attempt (a right password going on to the code step) leaves
// no lockout behind.
func TestRefundTakesBackALockout(t *testing.T) {
	th := newLoginThrottle()
	for range loginFreeFailures {
		th.fail("192.0.2.8")
	}
	if reserve(throttleKey{th, "192.0.2.8"}) != 0 {
		t.Fatal("the sixth attempt was refused before it was made")
	}
	if th.retryAfter("192.0.2.8") == 0 {
		t.Fatal("the sixth attempt set no lockout")
	}
	th.refund("192.0.2.8")
	if d := th.retryAfter("192.0.2.8"); d != 0 {
		t.Errorf("still locked for %v after the refund", d)
	}
}

// Filling the table evicts the oldest unlocked records, not everything, so
// traffic from many addresses cannot reset a lockout.
func TestFillingTheTableKeepsLockouts(t *testing.T) {
	th := newLoginThrottle()
	for range loginFreeFailures + 3 {
		th.fail("victim")
	}
	before := th.retryAfter("victim")
	if before == 0 {
		t.Fatal("victim not locked")
	}
	for i := range 2 * loginMaxClients {
		th.fail(fmt.Sprintf("filler-%d", i))
	}
	if len(th.clients) > loginMaxClients {
		t.Errorf("table grew to %d", len(th.clients))
	}
	if th.retryAfter("victim") == 0 {
		t.Error("filling the table cleared a lockout")
	}
}

// Over HTTP: a burst of wrong codes in parallel, each on its own pending
// sign-in, is cut off after the free attempts.
func TestParallelWrongCodesAreCutOff(t *testing.T) {
	ts := authServer(t)
	loginClient(t, ts.URL, "admin", "adminpass1") // enrolls
	clients := make([]*http.Client, 30)
	for i := range clients {
		clients[i] = jarClient()
		if code, first := postJSON(t, clients[i], ts.URL+"/api/login", map[string]string{"username": "admin", "password": "adminpass1"}); code != 200 || first["second_step"] != "code" {
			t.Fatalf("sign-in %d → %d %v", i, code, first)
		}
	}
	var wg sync.WaitGroup
	var judged atomic.Int64
	for _, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := strings.NewReader(`{"code":"000000"}`)
			r, err := c.Post(ts.URL+"/api/login/code", "application/json", b)
			if err != nil {
				return
			}
			r.Body.Close()
			if r.StatusCode != http.StatusTooManyRequests {
				judged.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := judged.Load(); n > loginFreeFailures+1 {
		t.Errorf("%d of 30 parallel wrong codes were judged, want at most %d", n, loginFreeFailures+1)
	}
}

// PUT /api/users/{id} changes only what it is sent: a role or a password
// alone leaves the user name as it was.
func TestUpdateUserKeepsLeftOutFields(t *testing.T) {
	ts, st, accounts := u7Server(t)
	ctx := context.Background()
	if err := accounts.CreateUser(ctx, "seed", "otto", "synthetic-pass-1", account.RoleOperator); err != nil {
		t.Fatal(err)
	}
	u, _, _ := st.UserByName(ctx, "otto")
	path := "/api/users/" + itoa(u.ID)
	if code, body := u7Do(t, ts, testToken, "", "PUT", path, map[string]string{"role": "viewer"}); code != 200 {
		t.Fatalf("role only → %d %s", code, body)
	}
	if code, body := u7Do(t, ts, testToken, "", "PUT", path, map[string]string{"password": "synthetic-pass-2"}); code != 200 {
		t.Fatalf("password only → %d %s", code, body)
	}
	got, ok, _ := st.UserByID(ctx, u.ID)
	if !ok || got.Username != "otto" || got.Role != account.RoleViewer {
		t.Errorf("after partial updates: %+v, want otto, viewer", got)
	}
	if code, _ := u7Do(t, ts, testToken, "", "PUT", path, map[string]string{"username": " "}); code != 400 {
		t.Errorf("blank user name → %d, want 400", code)
	}
	if code, _ := u7Do(t, ts, testToken, "", "PUT", "/api/users/99999", map[string]string{"role": "viewer"}); code != 404 {
		t.Errorf("missing account → %d, want 404", code)
	}
}

// A user name that is taken is a clear 409, on create and on rename, not the
// database's constraint text. New names are trimmed, and one that is empty
// after trimming is refused. A name stored with spaces before names were
// trimmed is kept by a change that does not rename the account.
func TestUserNamesAreTrimmedAndUnique(t *testing.T) {
	ts, st, accounts := u7Server(t)
	ctx := context.Background()
	for _, n := range []string{"otto", "vera"} {
		if err := accounts.CreateUser(ctx, "seed", n, "synthetic-pass-1", account.RoleViewer); err != nil {
			t.Fatal(err)
		}
	}
	vera, _, _ := st.UserByName(ctx, "vera")
	for _, c := range []struct {
		method, path string
		body         map[string]string
	}{
		{"POST", "/api/users", map[string]string{"username": "otto", "password": "synthetic-pass-2", "role": "viewer"}},
		{"POST", "/api/users", map[string]string{"username": " OTTO ", "password": "synthetic-pass-2", "role": "viewer"}},
		{"PUT", "/api/users/" + itoa(vera.ID), map[string]string{"username": "otto"}},
		{"PUT", "/api/users/" + itoa(vera.ID), map[string]string{"username": "Otto "}},
	} {
		code, body := u7Do(t, ts, testToken, "", c.method, c.path, c.body)
		if code != http.StatusConflict || !strings.Contains(body, "that user name is taken") || strings.Contains(body, "UNIQUE") {
			t.Errorf("%s %s %v → %d %s, want 409 that user name is taken", c.method, c.path, c.body, code, body)
		}
	}
	// The store reports a lost race the same way.
	if _, err := st.CreateUser(ctx, account.User{Username: "otto", Role: account.RoleViewer, PasswordHash: "x"}); !errors.Is(err, account.ErrUserExists) {
		t.Errorf("store create of a taken name → %v, want ErrUserExists", err)
	}

	if code, body := u7Do(t, ts, testToken, "", "POST", "/api/users", map[string]string{"username": "  sam  ", "password": "synthetic-pass-2", "role": "viewer"}); code != 200 {
		t.Fatalf("create with spaces → %d %s", code, body)
	}
	if _, ok, _ := st.UserByName(ctx, "sam"); !ok {
		t.Error("new user name was not trimmed")
	}
	if code, _ := u7Do(t, ts, testToken, "", "POST", "/api/users", map[string]string{"username": "   ", "password": "synthetic-pass-2", "role": "viewer"}); code != 400 {
		t.Errorf("blank new user name → %d, want 400", code)
	}
	if code, body := u7Do(t, ts, testToken, "", "PUT", "/api/users/"+itoa(vera.ID), map[string]string{"username": " vera2 "}); code != 200 {
		t.Fatalf("rename with spaces → %d %s", code, body)
	}
	if got, _, _ := st.UserByID(ctx, vera.ID); got.Username != "vera2" {
		t.Errorf("rename kept spaces: %q", got.Username)
	}
	// Renaming to the same name in another case is the account's own name.
	if code, body := u7Do(t, ts, testToken, "", "PUT", "/api/users/"+itoa(vera.ID), map[string]string{"username": "Vera2"}); code != 200 {
		t.Errorf("rename to own name in another case → %d %s", code, body)
	}

	// Look-alike names: an invisible character is refused, and a name is
	// compared in its NFC form, also against one stored decomposed earlier.
	for _, n := range []string{"otto\u200b", "ot\u200dto", "\u202eotto", "otto\x00"} {
		if code, body := u7Do(t, ts, testToken, "", "POST", "/api/users", map[string]string{"username": n, "password": "synthetic-pass-2", "role": "viewer"}); code != 400 {
			t.Errorf("name %q → %d %s, want 400", n, code, body)
		}
	}
	if code, body := u7Do(t, ts, testToken, "", "POST", "/api/users", map[string]string{"username": "jose\u0301", "password": "synthetic-pass-2", "role": "viewer"}); code != 200 {
		t.Fatalf("decomposed name → %d %s", code, body)
	}
	if _, ok, _ := st.UserByName(ctx, "jos\u00e9"); !ok {
		t.Error("new name was not stored in NFC")
	}
	if _, err := st.CreateUser(ctx, account.User{Username: "rene\u0301", Role: account.RoleViewer, PasswordHash: "x"}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"jos\u00e9", "Ren\u00e9"} {
		if code, _ := u7Do(t, ts, testToken, "", "POST", "/api/users", map[string]string{"username": n, "password": "synthetic-pass-2", "role": "viewer"}); code != http.StatusConflict {
			t.Errorf("name %q in another normal form → %d, want 409", n, code)
		}
	}

	id, err := st.CreateUser(ctx, account.User{Username: " legacy ", Role: account.RoleViewer, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if code, body := u7Do(t, ts, testToken, "", "PUT", "/api/users/"+itoa(id), map[string]string{"role": "operator"}); code != 200 {
		t.Fatalf("role change on an old spaced name → %d %s", code, body)
	}
	if got, _, _ := st.UserByID(ctx, id); got.Username != " legacy " || got.Role != account.RoleOperator {
		t.Errorf("old spaced name after a role change: %+v, want \" legacy \" kept", got)
	}
}

// Sign-in compares names the way a new name is checked (NFC, any case), with
// a name typed exactly as stored winning, and refuses a name that matches
// two older accounts only that way. A taken-name check also matches a name
// stored with spaces before names were trimmed.
func TestSignInMatchesNamesLikeCreate(t *testing.T) {
	ts, st, accounts := u7Server(t)
	ctx := context.Background()
	login := func(name string) (int, string) {
		t.Helper()
		return u7Do(t, ts, "", "", "POST", "/api/login", map[string]string{"username": name, "password": "synthetic-pass-1"})
	}
	if err := accounts.CreateUser(ctx, "seed", "caf\u00e9", "synthetic-pass-1", account.RoleViewer); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"caf\u00e9", "CAF\u00c9", "cafe\u0301", "CAFE\u0301"} {
		if code, body := login(n); code != 200 {
			t.Errorf("sign in as %q → %d %s, want 200", n, code, body)
		}
	}
	if code, _ := login("cafe"); code != 401 {
		t.Errorf("sign in as cafe → %d, want 401", code)
	}

	// Two accounts from before 2.1 that differ only in normal form or in
	// non-ASCII case: each signs in as typed, any other form is refused.
	hash, _ := bcrypt.GenerateFromPassword([]byte("synthetic-pass-1"), bcrypt.MinCost)
	for _, n := range []string{"r\u00e9mi", "R\u00c9MI"} {
		if _, err := st.CreateUser(ctx, account.User{Username: n, Role: account.RoleViewer, PasswordHash: string(hash)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"r\u00e9mi", "R\u00c9MI"} {
		if code, body := login(n); code != 200 {
			t.Errorf("sign in exactly as %q → %d %s, want 200", n, code, body)
		}
	}
	if code, body := login("re\u0301mi"); code != 401 || !strings.Contains(body, "more than one account") {
		t.Errorf("ambiguous sign-in → %d %s, want 401 naming the problem", code, body)
	}

	if _, err := st.CreateUser(ctx, account.User{Username: " spaced ", Role: account.RoleViewer, PasswordHash: string(hash)}); err != nil {
		t.Fatal(err)
	}
	if code, _ := u7Do(t, ts, testToken, "", "POST", "/api/users", map[string]string{"username": "spaced", "password": "synthetic-pass-2", "role": "viewer"}); code != http.StatusConflict {
		t.Errorf("new name matching an old spaced one → %d, want 409", code)
	}
}
