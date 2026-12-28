package main

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/config"
)

// setup refuses an admin name the daemon would refuse at first run, with
// the same rules and message as every other new user name (2.1.3 item 1).
func TestSetupRefusesAnAdminNameTheDaemonWould(t *testing.T) {
	dir := t.TempDir()
	for name, want := range map[string]error{
		strings.Repeat("a", 65): account.ErrUsernameLength,
		"ad\u200ba":             account.ErrUsernameChars,
		"\u0430dmin":            account.ErrUsernameScripts,
		"   ":                   account.ErrEmptyUsername,
	} {
		cfg := filepath.Join(dir, "config.yaml")
		err := cmdSetup([]string{"-non-interactive", "-admin-user", name, "-admin-password", "synthetic-pass-1",
			"-interface", "lo", "-probe-subnet", "-", "-config", cfg, "-env", filepath.Join(dir, "tessera.env")})
		if !errors.Is(err, want) || !strings.Contains(err.Error(), want.Error()) {
			t.Errorf("admin name %q: err = %v, want %v", name, err, want)
		}
		if _, err := os.Stat(cfg); err == nil {
			t.Errorf("admin name %q: setup wrote a config", name)
		}
	}
	if _, err := cleanAdminUser(strings.Repeat("a", 64)); err != nil {
		t.Errorf("64 letters: %v", err)
	}
	if got, err := cleanAdminUser("  cafe\u0301 "); err != nil || got != "caf\u00e9" {
		t.Errorf("cleanAdminUser trims and normalizes: %q, %v", got, err)
	}
}

// The admin name and the other free-text answers are written so YAML reads
// them back as they were typed (2.1.3): a bare "#ops" was a comment and
// left the install with no admin.
func TestSetupConfigQuotesFreeTextAnswers(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"#ops", "ops: east", "yes", "'ada'", "[ada]", "ada #1", "@ada", "007", "ada \U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f"} {
		s := setupAnswers{Port: 10404, ListenAddr: "127.0.0.1:10404", AdminUser: name,
			MgmtIface: "eth0 #a", SpanNIC: "span: 0", UnifiURL: "https://unifi.example.com/#x"}
		text, _ := render(s)
		path := filepath.Join(dir, "config.yaml")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Errorf("admin name %q: config does not load: %v", name, err)
			continue
		}
		if cfg.API.AuthUser != name {
			t.Errorf("auth_user read back as %q, want %q", cfg.API.AuthUser, name)
		}
		if cfg.UniFi.BaseURL != s.UnifiURL || cfg.Sensor.Sources[0].NIC != s.SpanNIC {
			t.Errorf("UniFi URL %q, span %q; want them as typed", cfg.UniFi.BaseURL, cfg.Sensor.Sources[0].NIC)
		}
	}
}

// Interactive setup asks again for a refused admin name, and offers
// "admin" so the end of piped input cannot loop; the password is read from
// the same reader as the other answers when stdin is not a terminal.
func TestSetupAsksAgainForARefusedAdminName(t *testing.T) {
	in := bufio.NewReader(strings.NewReader(strings.Repeat("a", 65) + "\nada\nsynthetic-pass-1\n"))
	if got := askAdminUser(in, "admin"); got != "ada" {
		t.Errorf("askAdminUser = %q, want ada", got)
	}
	prev := stdinIsTerminal
	stdinIsTerminal = func() bool { return false }
	t.Cleanup(func() { stdinIsTerminal = prev })
	if got := askPassword(in, "Admin password"); got != "synthetic-pass-1" {
		t.Errorf("askPassword = %q, want the next piped line", got)
	}
	eof := bufio.NewReader(strings.NewReader(""))
	if got := askAdminUser(eof, strings.Repeat("a", 65)); got != "admin" {
		t.Errorf("askAdminUser at end of input with a refused default = %q, want admin", got)
	}
}
