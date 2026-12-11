package api

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// A taken port is an error from Listen, which the daemon calls before it
// starts anything, so a second Tessera exits instead of running unreachable.
func TestListenRefusesATakenPort(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	srv := New(Options{ListenAddr: held.Addr().String(), EffectiveConfig: config.Default()})
	err = srv.Listen()
	if err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("Listen on a taken port → %v, want an already-in-use error", err)
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Errorf("Listen error %v does not unwrap to EADDRINUSE; the daemon maps that to its in-use exit status", err)
	}
	if err := srv.ListenAndServe(context.Background()); err == nil {
		t.Error("ListenAndServe on a taken port returned nil")
	}
}

func u7Login(t *testing.T, accounts *account.Manager, name string) string {
	t.Helper()
	tok, _, err := accounts.Login(context.Background(), name, "synthetic-pass-1")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// Changing your password signs out every other session of the account and
// keeps the one that changed it.
func TestPasswordChangeEndsOtherSessions(t *testing.T) {
	ts, _, accounts := u7Server(t)
	if err := accounts.CreateUser(context.Background(), "seed", "violet", "synthetic-pass-1", account.RoleViewer); err != nil {
		t.Fatal(err)
	}
	a, b := u7Login(t, accounts, "violet"), u7Login(t, accounts, "violet")
	code, body := u7Do(t, ts, "", a, "POST", "/api/me/password", map[string]string{"current": "synthetic-pass-1", "new": "synthetic-pass-2"})
	if code != 200 || !strings.Contains(body, "other_sessions_ended") {
		t.Fatalf("change password → %d %s", code, body)
	}
	if code, _ := u7Do(t, ts, "", b, "GET", "/api/me", nil); code != 401 {
		t.Errorf("other session after a password change → %d, want 401", code)
	}
	if code, _ := u7Do(t, ts, "", a, "GET", "/api/me", nil); code != 200 {
		t.Errorf("the changing session → %d, want it kept", code)
	}
}

// Sign out everywhere else: other sessions end, this one stays, and a token
// (not a session) is refused.
func TestLogoutOthers(t *testing.T) {
	ts, _, accounts := u7Server(t)
	ctx := context.Background()
	for _, n := range []string{"violet", "vance"} {
		if err := accounts.CreateUser(ctx, "seed", n, "synthetic-pass-1", account.RoleViewer); err != nil {
			t.Fatal(err)
		}
	}
	a, b, other := u7Login(t, accounts, "violet"), u7Login(t, accounts, "violet"), u7Login(t, accounts, "vance")
	if code, body := u7Do(t, ts, "", a, "POST", "/api/me/logout-others", nil); code != 200 {
		t.Fatalf("logout-others → %d %s", code, body)
	}
	for _, c := range []struct {
		who, cookie string
		want        int
	}{{"this session", a, 200}, {"other session", b, 401}, {"another account", other, 200}} {
		if code, _ := u7Do(t, ts, "", c.cookie, "GET", "/api/me", nil); code != c.want {
			t.Errorf("%s → %d, want %d", c.who, code, c.want)
		}
	}
	if code, _ := u7Do(t, ts, testToken, "", "POST", "/api/me/logout-others", nil); code != 403 {
		t.Errorf("logout-others by token → %d, want 403", code)
	}
}

// Renaming an account ends its sessions, and an account created later under
// the old name inherits none of them.
func TestRenameThenReuseOfAName(t *testing.T) {
	ts, st, accounts := u7Server(t)
	ctx := context.Background()
	if err := accounts.CreateUser(ctx, "seed", "otto", "synthetic-pass-1", account.RoleOperator); err != nil {
		t.Fatal(err)
	}
	old := u7Login(t, accounts, "otto")
	users, _ := st.ListUsers(ctx)
	var id int64
	for _, u := range users {
		if u.Username == "otto" {
			id = u.ID
		}
	}
	if code, body := u7Do(t, ts, testToken, "", "PUT", "/api/users/"+itoa(id), map[string]any{"username": "otis", "role": "operator"}); code != 200 {
		t.Fatalf("rename → %d %s", code, body)
	}
	if err := accounts.CreateUser(ctx, "seed", "otto", "synthetic-pass-1", account.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	code, body := u7Do(t, ts, "", old, "GET", "/api/me", nil)
	if code != 401 {
		t.Errorf("old session after rename and reuse → %d %s, want 401", code, body)
	}
}

// A backup from a newer schema is refused at upload, and nothing is staged.
func TestRestoreRefusesNewerSchema(t *testing.T) {
	ts, _, _ := u7Server(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "newer.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	db, _ := sql.Open("sqlite", path)
	if _, err := db.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES ('0099_from_the_future', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	body, _ := os.ReadFile(path)
	req, _ := http.NewRequest("POST", ts.URL+"/api/restore", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Errorf("newer-schema restore → %d, want 400", resp.StatusCode)
	}
	if err := sqlite.CheckRestore(context.Background(), path); !errors.Is(err, sqlite.ErrNewerSchema) {
		t.Errorf("CheckRestore → %v, want ErrNewerSchema", err)
	}
}

// A secret the environment supplies is reported as such, and a connection
// test after Clear uses the environment's value, not the cleared one.
func TestEnvironmentSecrets(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, "env.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	cipher, _ := secret.New(secret.GenerateKey())
	base := config.Default()
	base.Secrets.FingerbankKey = "env-synthetic-key"
	svc := settings.New(st, cipher)
	stored := "stored-synthetic-key"
	if err := svc.SaveSecrets(context.Background(), settings.SecretsInput{FingerbankKey: &stored}); err != nil {
		t.Fatal(err)
	}
	eff, _ := svc.Effective(context.Background(), base)
	srv := New(Options{ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: account.NewManager(st),
		Settings: svc, EffectiveConfig: eff, BaseConfig: &base, Store: st, DataDir: dir})
	s := srv
	r, _ := http.NewRequest("GET", "/", nil)
	if got := s.savedSecrets(r).FingerbankKey; got != stored {
		t.Fatalf("saved key → %q, want the stored one", got)
	}
	empty := ""
	if err := svc.SaveSecrets(context.Background(), settings.SecretsInput{FingerbankKey: &empty}); err != nil {
		t.Fatal(err)
	}
	if got := s.savedSecrets(r).FingerbankKey; got != "env-synthetic-key" {
		t.Errorf("after Clear the test uses %q, want the environment's value", got)
	}
	flags := settings.EnvSecretFlags(base.Secrets)
	if !flags.FingerbankKey || flags.UniFiAPIKey {
		t.Errorf("env flags %+v, want only the Fingerbank key", flags)
	}
}

// A webhook test error never carries the webhook's path.
func TestWebhookErrorKeepsOnlySchemeAndHost(t *testing.T) {
	raw := "https://hooks.example.com/services/T0SYNTH/B0SYNTH/synthsecretpath"
	err := webhookError(errors.New(`Post "`+raw+`": dial tcp 192.0.2.10:443: connection refused; bad path /services/T0SYNTH/B0SYNTH/synthsecretpath`), raw)
	if strings.Contains(err.Error(), "T0SYNTH") || strings.Contains(err.Error(), "synthsecretpath") {
		t.Errorf("path leaked: %s", err)
	}
	if !strings.Contains(err.Error(), "https://hooks.example.com") {
		t.Errorf("host missing: %s", err)
	}
}

// Wrong setup tokens are throttled per client.
func TestSetupTokenIsThrottled(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, "setup.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	srv := New(Options{ListenAddr: "127.0.0.1:0", Accounts: account.NewManager(st), Store: st,
		FirstRun: true, SetupToken: "synthetic-setup-token", EffectiveConfig: config.Default(), DataDir: dir})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	try := func(tok string) int {
		code, _ := u7Do(t, ts, "", "", "POST", "/api/setup", map[string]string{"token": tok, "username": "ada", "password": "synthetic-pass-1"})
		return code
	}
	codes := []int{}
	for range 7 {
		codes = append(codes, try("wrong"))
	}
	if codes[0] != 401 || codes[len(codes)-1] != 429 {
		t.Errorf("wrong setup tokens → %v, want 401 at first and 429 once throttled", codes)
	}
	// While throttled, even the right token waits.
	if code := try("synthetic-setup-token"); code != 429 {
		t.Errorf("right token while throttled → %d, want 429", code)
	}
}
