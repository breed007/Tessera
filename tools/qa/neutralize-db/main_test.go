package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"
)

// seedEverythingOn builds a synthetic database with every setting that can send
// traffic turned on, every address and credential filled in, an API token
// and a session.
func seedEverythingOn(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "copy.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	var e settings.Editable
	v := reflect.ValueOf(&e).Elem()
	for i := 0; i < v.NumField(); i++ {
		if f := v.Field(i); f.Kind() == reflect.Bool {
			f.SetBool(true)
		}
	}
	e.APIListenAddr = "0.0.0.0:10404"
	e.UniFiBaseURL = "https://192.0.2.1"
	e.ProxmoxInstances = []config.ProxmoxInstance{{BaseURL: "https://192.0.2.2:8006"}}
	e.ActiveProbeSubnets = []string{"192.0.2.0/24"}
	e.SNMPCommunities = []string{"example"}
	e.DNSServerURL, e.DNSServerUser, e.DNSServerType = "http://192.0.2.53", "admin", "adguard"
	e.FingerbankMode = "api"
	e.AlertsKind = "generic"
	cipher, _ := secret.New(secret.GenerateKey())
	svc := settings.New(st, cipher)
	if err := svc.SaveEditable(ctx, e); err != nil {
		t.Fatal(err)
	}
	s := func(v string) *string { return &v }
	if err := svc.SaveSecrets(ctx, settings.SecretsInput{
		UniFiUsername: s("example-user"), UniFiPassword: s("example-pass"), AlertURL: s("https://hooks.example.invalid/x"),
		FingerbankKey: s("example-key"), SNMPCommunity: s("example"), DNSServerToken: s("example-token"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAPIToken(ctx, account.APIToken{Name: "ci", Hash: "00", Role: account.RoleViewer, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "example-session", 1, "admin", account.RoleAdmin, time.Now().Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateUser(ctx, account.User{Username: "ada", Role: account.RoleAdmin, PasswordHash: "x", CreatedAt: time.Now(), UpdatedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnableTOTP(ctx, id, "sealed-example", 1, []string{"example-hash"}); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNeutralizeEverythingOn(t *testing.T) {
	path := seedEverythingOn(t)

	var out bytes.Buffer
	if err := run([]string{"-db", path, "-check"}, &out); err == nil {
		t.Fatalf("-check passed a copy with everything on:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "NOT SAFE") {
		t.Errorf("-check did not say why:\n%s", out.String())
	}

	out.Reset()
	if err := run([]string{"-db", path, "-port", "18555"}, &out); err != nil {
		t.Fatalf("neutralize: %v\n%s", err, out.String())
	}
	for _, leak := range []string{"192.0.2", "example", "hooks", "admin"} {
		if strings.Contains(out.String(), leak) {
			t.Errorf("the summary prints a value (%q):\n%s", leak, out.String())
		}
	}

	// What Tessera itself would run with: every source off, loopback only,
	// even over a file config that turns everything on.
	ctx := context.Background()
	st, err := sqlite.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if u, _, _ := st.UserByName(ctx, "ada"); u.TwoStep {
		t.Error("an authenticator key survived neutralizing")
	}
	if n, _ := st.RecoveryCodesLeft(ctx, 1); n != 0 {
		t.Errorf("%d recovery codes survived neutralizing", n)
	}
	base := config.Default()
	base.UniFi.Enabled, base.ActiveProbe.Enabled, base.Sensor.Enabled = true, true, true
	base.DHCP.Enabled, base.DNS.Enabled, base.Fingerbank.Enabled, base.Alerts.Enabled = true, true, true, true
	cipher, _ := secret.New(secret.GenerateKey())
	cfg, err := settings.New(st, cipher).Effective(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UniFi.Enabled || cfg.UniFi.DeviceList || cfg.ActiveProbe.Enabled || len(cfg.ActiveProbe.Subnets) > 0 || cfg.Sensor.Enabled ||
		cfg.DHCP.Enabled || cfg.DNS.Enabled || cfg.Fingerbank.Enabled || cfg.Alerts.Enabled || cfg.Proxmox.Enabled {
		t.Errorf("something still runs: %+v", cfg)
	}
	if cfg.API.ListenAddr != "127.0.0.1:18555" {
		t.Errorf("listen address %q", cfg.API.ListenAddr)
	}
	if cfg.Secrets.UniFiPassword != "" || cfg.Secrets.AlertWebhookURL != "" || cfg.UniFi.BaseURL != "" {
		t.Error("a credential or controller address survived")
	}
	if toks, _ := st.ListAPITokens(ctx); len(toks) != 0 {
		t.Errorf("%d API tokens survived", len(toks))
	}

	out.Reset()
	if err := run([]string{"-db", path, "-check"}, &out); err != nil {
		t.Errorf("-check after neutralizing: %v\n%s", err, out.String())
	}
}

// A copy that has never stored settings still gets an explicit all-off row,
// so a config file cannot turn anything on behind it.
func TestNeutralizeWithNoStoredConfig(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "fresh.db")
	st, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	st.Close()
	var out bytes.Buffer
	if err := run([]string{"-db", path}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	ro, err := sqlite.OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	raw, ok, _ := ro.SettingGet(ctx, "config")
	var m map[string]any
	if !ok || json.Unmarshal([]byte(raw), &m) != nil || m["unifi_enabled"] != false || m["active_probe_enabled"] != false {
		t.Errorf("no explicit all-off config: %v", m)
	}
}

func TestRefusals(t *testing.T) {
	var out bytes.Buffer
	for name, args := range map[string][]string{
		"no -db":       {},
		"live dir":     {"-db", "/var/lib/tessera/tessera.db"},
		"default port": {"-db", "x.db", "-port", "10404"},
		"missing file": {"-db", filepath.Join(t.TempDir(), "absent.db")},
	} {
		if err := run(args, &out); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// setRaw overwrites the stored config row as is, the way a hand edit or an
// older build might have left it.
func setRaw(t *testing.T, path string, mutate func(m map[string]any)) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var raw string
	if err := db.QueryRow(`SELECT value FROM settings WHERE key='config'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	mutate(m)
	b, _ := json.Marshal(m)
	if _, err := db.Exec(`UPDATE settings SET value=? WHERE key='config'`, string(b)); err != nil {
		t.Fatal(err)
	}
}

// -check must judge the row the way Tessera reads it. A mistyped field or a
// key Tessera would read differently fails the check, and neutralizing such
// a row rewrites it into one that passes.
func TestCheckSeesWhatTesseraReads(t *testing.T) {
	cases := map[string]func(m map[string]any){
		"mistyped field": func(m map[string]any) { m["forget_dormant_days"] = "30" },
		"upper-case key": func(m map[string]any) { m["UNIFI_BASE_URL"] = "https://192.0.2.9"; m["Unifi_Enabled"] = true },
		"unknown key":    func(m map[string]any) { m["unifi_enabled_v2"] = true },
		"listen on all":  func(m map[string]any) { m["api_listen_addr"] = "0.0.0.0:18404" },
		"default port":   func(m map[string]any) { m["api_listen_addr"] = "127.0.0.1:10404" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			path := seedEverythingOn(t)
			var out bytes.Buffer
			if err := run([]string{"-db", path}, &out); err != nil {
				t.Fatalf("neutralize: %v\n%s", err, out.String())
			}
			setRaw(t, path, mutate)
			out.Reset()
			if err := run([]string{"-db", path, "-check"}, &out); err == nil {
				t.Fatalf("-check passed:\n%s", out.String())
			}
			if strings.Contains(out.String(), "192.0.2") {
				t.Errorf("the summary prints a value:\n%s", out.String())
			}
			out.Reset()
			if err := run([]string{"-db", path}, &out); err != nil {
				t.Errorf("neutralizing again: %v\n%s", err, out.String())
			}
		})
	}
}

// Every traffic switch, turned on alone after neutralizing, fails the check.
func TestEverySwitchFailsAlone(t *testing.T) {
	path := seedEverythingOn(t)
	var out bytes.Buffer
	if err := run([]string{"-db", path}, &out); err != nil {
		t.Fatal(err)
	}
	ty := reflect.TypeOf(settings.Editable{})
	n := 0
	for i := 0; i < ty.NumField(); i++ {
		name, _, _ := strings.Cut(ty.Field(i).Tag.Get("json"), ",")
		if !trafficBool(name) {
			continue
		}
		n++
		setRaw(t, path, func(m map[string]any) { m[name] = true })
		out.Reset()
		if err := run([]string{"-db", path, "-check"}, &out); err == nil {
			t.Errorf("%s on: -check passed", name)
		}
		setRaw(t, path, func(m map[string]any) { m[name] = false })
	}
	if n < 30 {
		t.Errorf("only %d traffic switches found; the key rules no longer match settings.Editable", n)
	}
	out.Reset()
	if err := run([]string{"-db", path, "-check"}, &out); err != nil {
		t.Errorf("all off again: %v\n%s", err, out.String())
	}
}
