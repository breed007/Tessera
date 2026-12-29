package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// u7Server is a server with an admin token, a store and a secret key, for the
// Settings, users, tokens and setup tests (2.0 U7). Data is synthetic.
func u7Server(t *testing.T) (*httptest.Server, *sqlite.Store, *account.Manager) {
	t.Helper()
	ts, st, accounts, _ := u7ServerAt(t)
	return ts, st, accounts
}

// u7ServerAt is u7Server that also returns the database file's path.
func u7ServerAt(t *testing.T) (*httptest.Server, *sqlite.Store, *account.Manager, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := sqlite.Open(filepath.Join(dir, "u7.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, _ := secret.New(secret.GenerateKey())
	accounts := account.NewManager(st)
	srv := New(Options{
		ListenAddr: "127.0.0.1:0", Token: testToken, Accounts: accounts,
		Settings: settings.New(st, cipher), EffectiveConfig: config.Default(), Store: st,
		DataDir: dir, DSN: filepath.Join(dir, "u7.db"),
	})
	ts := httptest.NewServer(srv.routes())
	t.Cleanup(ts.Close)
	return ts, st, accounts, filepath.Join(dir, "u7.db")
}

// u7Do sends one request with a bearer token or a session cookie and returns
// the status and body.
func u7Do(t *testing.T, ts *httptest.Server, bearer, cookie, method, path string, body any) (int, string) {
	t.Helper()
	var rdr io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, ts.URL+path, rdr)
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// TestSettingsScreensAreAdminOnly walks every endpoint the Settings, Users,
// API tokens and Backup screens call, as an operator and as a viewer, by
// token and by session. Each must refuse; only an admin reaches them.
func TestSettingsScreensAreAdminOnly(t *testing.T) {
	ts, _, accounts := u7Server(t)
	ctx := context.Background()
	for _, u := range []struct{ name, role string }{{"olive", "operator"}, {"violet", "viewer"}} {
		if err := accounts.CreateUser(ctx, "seed", u.name, "synthetic-pass-1", account.Role(u.role)); err != nil {
			t.Fatal(err)
		}
	}
	session := func(name string) string {
		tok, _, err := accounts.Login(ctx, name, "synthetic-pass-1")
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	mint := func(role string) string {
		code, body := u7Do(t, ts, testToken, "", "POST", "/api/tokens", map[string]any{"name": "t-" + role, "role": role})
		if code != 200 {
			t.Fatalf("mint %s token → %d %s", role, code, body)
		}
		var out struct{ Token string }
		_ = json.Unmarshal([]byte(body), &out)
		return out.Token
	}
	callers := []struct {
		who            string
		bearer, cookie string
	}{
		{"operator token", mint("operator"), ""},
		{"viewer token", mint("viewer"), ""},
		{"operator session", "", session("olive")},
		{"viewer session", "", session("violet")},
	}
	endpoints := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/settings", nil},
		{"PUT", "/api/settings", map[string]any{"editable": map[string]any{"api_listen_addr": "127.0.0.1:10404"}}},
		{"GET", "/api/users", nil},
		{"POST", "/api/users", map[string]any{"username": "mallory", "password": "synthetic-pass-2", "role": "admin"}},
		{"PUT", "/api/users/1", map[string]any{"username": "olive", "role": "admin"}},
		{"DELETE", "/api/users/1", nil},
		{"GET", "/api/tokens", nil},
		{"POST", "/api/tokens", map[string]any{"name": "x", "role": "admin"}},
		{"DELETE", "/api/tokens/1", nil},
		{"GET", "/api/backup", nil},
		{"POST", "/api/restore", nil},
		{"GET", "/api/restore", nil},
		{"DELETE", "/api/restore", nil},
		{"POST", "/api/restart", nil},
		{"GET", "/api/audit", nil},
		{"GET", "/api/system", nil},
		{"GET", "/api/setup/networks", nil},
		{"GET", "/api/v1/setup/networks", nil},
		{"POST", "/api/test/unifi", map[string]any{"base_url": "https://192.0.2.1"}},
		{"POST", "/api/test/proxmox", map[string]any{"base_url": "https://192.0.2.2:8006"}},
		{"POST", "/api/test/dns", map[string]any{"type": "adguard", "url": "http://192.0.2.3"}},
		{"POST", "/api/test/snmp", map[string]any{"ip": "192.0.2.4", "community": "synthetic"}},
		{"POST", "/api/test/fingerbank", map[string]any{"key": "synthetic"}},
		{"POST", "/api/test/alert", map[string]any{"kind": "webhook", "url": "http://192.0.2.5/hook"}},
	}
	for _, c := range callers {
		for _, e := range endpoints {
			if code, _ := u7Do(t, ts, c.bearer, c.cookie, e.method, e.path, e.body); code != http.StatusForbidden {
				t.Errorf("%s %s %s → %d, want 403", c.who, e.method, e.path, code)
			}
		}
	}

	// What every signed-in user may do for themselves: read who they are,
	// change their appearance and their own password.
	for _, c := range callers[2:] {
		if code, body := u7Do(t, ts, "", c.cookie, "PUT", "/api/me/preferences", map[string]any{"appearance": "dark"}); code != 200 {
			t.Errorf("%s PUT /api/me/preferences → %d %s, want 200", c.who, code, body)
		}
	}
	if code, body := u7Do(t, ts, "", callers[3].cookie, "POST", "/api/me/password", map[string]any{"current": "synthetic-pass-1", "new": "synthetic-pass-3"}); code != 200 {
		t.Errorf("viewer session change own password → %d %s, want 200", code, body)
	}
	// A token is not an account and has no password to change.
	if code, _ := u7Do(t, ts, callers[1].bearer, "", "POST", "/api/me/password", map[string]any{"current": "a", "new": "synthetic-pass-4"}); code != http.StatusForbidden {
		t.Errorf("viewer token change password → %d, want 403", code)
	}
}

// TestSettingsWritesRefuseCrossOrigin: the settings, users and token writes
// sit behind the same-origin check, like every other write.
func TestSettingsWritesRefuseCrossOrigin(t *testing.T) {
	ts, _, _ := u7Server(t)
	for _, e := range []struct{ method, path string }{
		{"PUT", "/api/settings"}, {"POST", "/api/users"}, {"POST", "/api/tokens"},
		{"DELETE", "/api/tokens/1"}, {"POST", "/api/restore"}, {"DELETE", "/api/restore"}, {"PUT", "/api/me/preferences"},
	} {
		req, _ := http.NewRequest(e.method, ts.URL+e.path, strings.NewReader("{}"))
		req.Header.Set("Authorization", "Bearer "+testToken)
		req.Header.Set("Origin", "https://attacker.example")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("cross-origin %s %s → %d, want 403", e.method, e.path, resp.StatusCode)
		}
	}
}

// TestTokenExpiry: a token can be given an end; the list shows it; once past
// it the token is refused, and it stays listed for the admin to revoke.
func TestTokenExpiry(t *testing.T) {
	ts, st, _ := u7Server(t)
	ctx := context.Background()

	code, body := u7Do(t, ts, testToken, "", "POST", "/api/tokens", map[string]any{"name": "dashboard", "role": "viewer", "expires_in_days": 30})
	if code != 200 {
		t.Fatalf("create with expiry → %d %s", code, body)
	}
	var made struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	_ = json.Unmarshal([]byte(body), &made)
	if d := time.Until(made.ExpiresAt); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Errorf("expires_at %v is not about 30 days out", made.ExpiresAt)
	}
	if code, _ := u7Do(t, ts, made.Token, "", "GET", "/api/v1/hosts", nil); code != 200 {
		t.Errorf("unexpired token → %d, want 200", code)
	}
	for _, days := range []int{-1, 3651} {
		if code, _ := u7Do(t, ts, testToken, "", "POST", "/api/tokens", map[string]any{"name": "x", "expires_in_days": days}); code != 400 {
			t.Errorf("expires_in_days %d → %d, want 400", days, code)
		}
	}
	if code, body := u7Do(t, ts, testToken, "", "POST", "/api/tokens", map[string]any{"name": "op", "role": "operator"}); code != 200 || strings.Contains(body, "expires_at") {
		t.Errorf("operator token without expiry → %d %s", code, body)
	}

	// An expired token, written straight to the store.
	plain := "tsk_" + strings.Repeat("ab", 32)
	sum := sha256.Sum256([]byte(plain))
	past := time.Now().Add(-time.Hour).UTC()
	if _, err := st.CreateAPIToken(ctx, account.APIToken{Name: "old", Role: account.RoleAdmin, Hash: hex.EncodeToString(sum[:]), CreatedAt: past.Add(-time.Hour), ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if code, _ := u7Do(t, ts, plain, "", "GET", "/api/v1/hosts", nil); code != http.StatusUnauthorized {
		t.Errorf("expired token → %d, want 401", code)
	}
	code, body = u7Do(t, ts, testToken, "", "GET", "/api/tokens", nil)
	if code != 200 || !strings.Contains(body, `"old"`) || !strings.Contains(body, "expires_at") {
		t.Errorf("token list → %d %s, want the expired token listed with its end", code, body)
	}
	if strings.Contains(body, plain) || strings.Contains(body, made.Token) || strings.Contains(body, hex.EncodeToString(sum[:])) {
		t.Error("token list includes a token or its hash")
	}
}

// TestScanRanges: Settings refuses a range the sweep cannot use, asks a
// second time for a newly added wide one, and keeps the sweep interval
// inside its bounds.
func TestScanRanges(t *testing.T) {
	ts, _, _ := u7Server(t)
	put := func(subnets []string, enabled, confirm bool, minutes int) (int, string) {
		return u7Do(t, ts, testToken, "", "PUT", "/api/settings", map[string]any{
			"editable": map[string]any{
				"api_listen_addr": "127.0.0.1:10404", "active_probe_enabled": enabled,
				"active_probe_subnets": subnets, "active_probe_interval_minutes": minutes,
			},
			"confirm_broad": confirm,
		})
	}
	for _, c := range []struct {
		subnets []string
		enabled bool
		want    string
	}{
		{[]string{"192.0.2.0/33"}, true, "not a range"},
		{[]string{"198.18.0.0/15"}, true, "wider than a /16"},
		{[]string{"2001:db8::/64"}, true, "IPv4"},
		{[]string{"198.18.0.0/16", "198.19.0.0/16"}, true, "at most 65536"},
		{nil, true, "at least one range"},
	} {
		code, body := put(c.subnets, c.enabled, true, 0)
		if code != 400 || !strings.Contains(body, c.want) {
			t.Errorf("subnets %v → %d %s, want 400 naming %q", c.subnets, code, body, c.want)
		}
		// A refusal is not saved, so it must not read like a kept warning.
		if strings.Contains(body, "skipped") {
			t.Errorf("subnets %v refused with warning wording: %s", c.subnets, body)
		}
	}
	// Host bits are masked, not refused.
	if code, body := put([]string{"192.0.2.7/24"}, true, false, 0); code != 200 {
		t.Fatalf("range with host bits → %d %s, want it saved masked", code, body)
	}
	if _, body := u7Do(t, ts, testToken, "", "GET", "/api/settings", nil); !strings.Contains(body, `"active_probe_subnets":["192.0.2.0/24"]`) {
		t.Errorf("host bits not masked on save: %s", body)
	}
	// A /24 and a single address need no second yes.
	if code, body := put([]string{" 192.0.2.0/24 ", "198.51.100.9"}, true, false, 0); code != 200 {
		t.Fatalf("ordinary ranges → %d %s", code, body)
	}
	_, body := u7Do(t, ts, testToken, "", "GET", "/api/settings", nil)
	if !strings.Contains(body, `"active_probe_subnets":["192.0.2.0/24","198.51.100.9/32"]`) {
		t.Errorf("saved ranges not canonical: %s", body)
	}
	// A new /20 needs confirm_broad, and says so.
	code, body := put([]string{"192.0.2.0/24", "198.18.0.0/20"}, true, false, 0)
	if code != 400 || !strings.Contains(body, "confirm_broad") || !strings.Contains(body, "198.18.0.0/20") {
		t.Errorf("new wide range → %d %s, want 400 asking for confirm_broad", code, body)
	}
	if code, body := put([]string{"192.0.2.0/24", "198.18.0.0/20"}, true, true, 0); code != 200 {
		t.Errorf("confirmed wide range → %d %s", code, body)
	}
	// Already confirmed: saving it again does not ask.
	if code, body := put([]string{"198.18.0.0/20"}, true, false, 30); code != 200 {
		t.Errorf("wide range already in effect → %d %s", code, body)
	}
	_, body = u7Do(t, ts, testToken, "", "GET", "/api/settings", nil)
	if !strings.Contains(body, `"active_probe_interval_minutes":30`) {
		t.Errorf("sweep interval not saved: %s", body)
	}
	for _, m := range []int{4, 241} {
		if code, _ := put([]string{"192.0.2.0/24"}, true, false, m); code != 400 {
			t.Errorf("interval %d minutes → %d, want 400", m, code)
		}
	}
	// Scanning off with no ranges is fine: nothing is probed.
	if code, body := put(nil, false, false, 0); code != 200 {
		t.Errorf("scanning off, no ranges → %d %s", code, body)
	}
}

// TestSecretsAreWriteOnly: a stored secret is reported as set and never sent
// back, and an empty string clears it.
func TestSecretsAreWriteOnly(t *testing.T) {
	ts, _, _ := u7Server(t)
	const hook = "https://hooks.example.test/synthetic-secret-path"
	editable := map[string]any{"api_listen_addr": "127.0.0.1:10404"}
	if code, body := u7Do(t, ts, testToken, "", "PUT", "/api/settings", map[string]any{"editable": editable, "secrets": map[string]any{"alert_url": hook}}); code != 200 {
		t.Fatalf("save secret → %d %s", code, body)
	}
	code, body := u7Do(t, ts, testToken, "", "GET", "/api/settings", nil)
	if code != 200 || !strings.Contains(body, `"alert_url_set":true`) {
		t.Errorf("secret not reported as set: %d %s", code, body)
	}
	if strings.Contains(body, "synthetic-secret-path") {
		t.Error("GET /api/settings echoed a stored secret")
	}
	if !strings.Contains(body, `"data_dir"`) || !strings.Contains(body, `"database"`) {
		t.Errorf("settings lack the data location: %s", body)
	}
	if code, body := u7Do(t, ts, testToken, "", "PUT", "/api/settings", map[string]any{"editable": editable, "secrets": map[string]any{"alert_url": ""}}); code != 200 {
		t.Fatalf("clear secret → %d %s", code, body)
	}
	if _, body := u7Do(t, ts, testToken, "", "GET", "/api/settings", nil); !strings.Contains(body, `"alert_url_set":false`) {
		t.Errorf("secret not cleared: %s", body)
	}
}

// TestLastAdminStays: the last admin can be neither demoted nor removed, and
// the refusal says why.
func TestLastAdminStays(t *testing.T) {
	ts, _, accounts := u7Server(t)
	ctx := context.Background()
	if err := accounts.CreateUser(ctx, "seed", "ada", "synthetic-pass-1", account.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	users, _ := accounts.ListUsers(ctx)
	id := users[0].ID
	path := "/api/users/" + strconv.FormatInt(id, 10)
	if code, body := u7Do(t, ts, testToken, "", "PUT", path, map[string]any{"username": "ada", "role": "viewer"}); code != 400 || !strings.Contains(body, "last admin") {
		t.Errorf("demote last admin → %d %s", code, body)
	}
	if code, body := u7Do(t, ts, testToken, "", "DELETE", path, nil); code != 400 || !strings.Contains(body, "last admin") {
		t.Errorf("remove last admin → %d %s", code, body)
	}
}

// TestSuggestNetworks: the guided start offers the server's own IPv4
// networks and nothing it could not sweep.
func TestSuggestNetworks(t *testing.T) {
	pp := func(s string) netip.Prefix { return netip.MustParsePrefix(s) }
	got := suggestNetworks(map[string][]netip.Prefix{
		"eth0":    {pp("192.0.2.17/24"), pp("fe80::1/64"), pp("2001:db8::5/64")},
		"eth1":    {pp("198.51.100.1/22")},
		"docker0": {pp("198.18.0.1/15")},    // wider than the sweep allows
		"tun0":    {pp("203.0.113.9/32")},   // point to point
		"wlan0":   {pp("169.254.10.10/16")}, // link-local
		"eth2":    {pp("192.0.2.200/24")},   // same network as eth0
	})
	var cidrs []string
	for _, n := range got {
		cidrs = append(cidrs, n.Interface+" "+n.CIDR)
	}
	want := []string{"eth0 192.0.2.0/24", "eth1 198.51.100.0/22"}
	if strings.Join(cidrs, ",") != strings.Join(want, ",") {
		t.Errorf("suggested %v, want %v", cidrs, want)
	}
	for _, n := range got {
		if n.CIDR == "198.51.100.0/22" && n.Addresses != 1022 {
			t.Errorf("a /22 has %d usable addresses, want 1022", n.Addresses)
		}
	}
}

// TestSetupNetworksForAdmin: an admin gets the suggestions, and the endpoint
// reads interfaces only.
func TestSetupNetworksForAdmin(t *testing.T) {
	ts, _, _ := u7Server(t)
	prev := interfaceAddrs
	interfaceAddrs = func() (map[string][]netip.Prefix, error) {
		return map[string][]netip.Prefix{"eth0": {netip.MustParsePrefix("192.0.2.10/24")}}, nil
	}
	t.Cleanup(func() { interfaceAddrs = prev })
	code, body := u7Do(t, ts, testToken, "", "GET", "/api/v1/setup/networks", nil)
	if code != 200 || !strings.Contains(body, `"cidr":"192.0.2.0/24"`) || !strings.Contains(body, `"addresses":254`) {
		t.Errorf("setup networks → %d %s", code, body)
	}
}

// TestScanRulesDoNotBlockUpgrades covers an install whose saved ranges and
// interval predate the U7 rules: every other setting still saves, the old
// values are kept and reported as warnings, and only a change is held to the
// rules.
func TestScanRulesDoNotBlockUpgrades(t *testing.T) {
	ts, st, _ := u7Server(t)
	cipher, _ := secret.New(secret.GenerateKey())
	old := settings.Editable{
		APIListenAddr:              "127.0.0.1:10404",
		ActiveProbeEnabled:         true,
		ActiveProbeSubnets:         []string{"198.18.0.0/15", "2001:db8::/64", "192.0.2.7/24"},
		ActiveProbeIntervalMinutes: 2,
	}
	if err := settings.New(st, cipher).SaveEditable(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	_, body := u7Do(t, ts, testToken, "", "GET", "/api/settings", nil)
	for _, want := range []string{"198.18.0.0/15 is wider", "2001:db8::/64 is an IPv6 range", "every 2 minutes"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET scan_warnings missing %q: %s", want, body)
		}
	}
	put := func(e map[string]any) (int, string) {
		return u7Do(t, ts, testToken, "", "PUT", "/api/settings", map[string]any{"editable": e})
	}
	base := func() map[string]any {
		return map[string]any{
			"api_listen_addr": "127.0.0.1:10404", "active_probe_enabled": true,
			"active_probe_subnets":          []string{"198.18.0.0/15", "2001:db8::/64", "192.0.2.7/24"},
			"active_probe_interval_minutes": 2, "fingerbank_enabled": true,
		}
	}
	// An unrelated edit saves; the old values stay, host bits masked.
	code, body := put(base())
	if code != 200 || !strings.Contains(body, "warnings") || !strings.Contains(body, "wider than a /16") {
		t.Fatalf("unrelated edit on an upgraded install → %d %s, want 200 with warnings", code, body)
	}
	_, body = u7Do(t, ts, testToken, "", "GET", "/api/settings", nil)
	if !strings.Contains(body, `"active_probe_subnets":["198.18.0.0/15","2001:db8::/64","192.0.2.0/24"]`) {
		t.Errorf("old ranges not kept as saved: %s", body)
	}
	// A new out-of-rule range is still refused.
	e := base()
	e["active_probe_subnets"] = []string{"198.18.0.0/15", "2001:db8::/64", "192.0.2.0/24", "2001:db8:1::/48"}
	if code, body := put(e); code != 400 || !strings.Contains(body, "IPv6 range") {
		t.Errorf("new wide range → %d %s, want 400", code, body)
	}
	// So is a new out-of-range interval.
	e = base()
	e["active_probe_interval_minutes"] = 3
	if code, _ := put(e); code != 400 {
		t.Errorf("changed interval out of range → %d, want 400", code)
	}
	// Scanning that was on with no ranges keeps saving, with a warning.
	old.ActiveProbeSubnets = nil
	old.ActiveProbeIntervalMinutes = 0
	if err := settings.New(st, cipher).SaveEditable(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	e = base()
	e["active_probe_subnets"] = []string{}
	e["active_probe_interval_minutes"] = 0
	if code, body := put(e); code != 200 || !strings.Contains(body, "no ranges") {
		t.Errorf("scanning on, no ranges, unchanged → %d %s, want 200 with a warning", code, body)
	}
}
