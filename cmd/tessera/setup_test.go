package main

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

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

// stubTerminal makes setup believe stdin is, or is not, a terminal.
func stubTerminal(t *testing.T, tty bool) {
	t.Helper()
	prev := stdinIsTerminal
	stdinIsTerminal = func() bool { return tty }
	t.Cleanup(func() { stdinIsTerminal = prev })
}

// pipeStdin feeds text to setup as its standard input.
func pipeStdin(t *testing.T, text string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	prev := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = prev; f.Close() })
}

// Piped setup stops at a refused answer, writes nothing and repeats none of
// the input (2.1.3 QA): asking again took the password line as the admin
// name and the next answer as the password.
func TestPipedSetupStopsAtARefusedAnswer(t *testing.T) {
	stubTerminal(t, false)
	const pass = "synthetic-pass-word"
	long := strings.Repeat("x", 70)
	for name, input := range map[string]string{
		"admin name": "lo0\n\n18620\nn\n" + long + "\n" + pass + "\nn\nn\nn\n",
		"port":       "lo0\n\n99999\nn\nada\n" + pass + "\nn\nn\nn\n",
		"subnet":     "lo0\n\n18620\nn\nada\n" + pass + "\ny\n192.0.2.0/24 # " + pass + "\nn\nn\n",
		"interface":  "lo0\t" + pass + "\n\n18620\nn\nada\n" + pass + "\nn\nn\nn\n",
		"UniFi URL":  "lo0\n\n18620\nn\nada\n" + pass + "\nn\ny\nhttps://unifi.example.com/\x1b" + pass + "\nn\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			pipeStdin(t, input)
			err := cmdSetup([]string{"-config", filepath.Join(dir, "config.yaml"), "-env", filepath.Join(dir, "tessera.env")})
			if err == nil {
				t.Fatal("setup accepted the input")
			}
			if strings.Contains(err.Error(), pass) || strings.Contains(err.Error(), long) {
				t.Errorf("the error repeats an answer: %v", err)
			}
			if entries, _ := os.ReadDir(dir); len(entries) > 0 {
				t.Errorf("setup wrote %v", entries)
			}
		})
	}
	// The same answers, all valid, go through, and the password is the
	// password.
	dir := t.TempDir()
	pipeStdin(t, "lo0\n\n18620\nn\nada\n"+pass+"\ny\n192.0.2.0/24, 198.51.100.0/24\nn\nn\n")
	if err := cmdSetup([]string{"-config", filepath.Join(dir, "config.yaml"), "-env", filepath.Join(dir, "tessera.env")}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.API.AuthUser != "ada" || len(cfg.ActiveProbe.Subnets) != 2 || cfg.ActiveProbe.Subnets[1] != "198.51.100.0/24" {
		t.Errorf("auth_user %q, subnets %q", cfg.API.AuthUser, cfg.ActiveProbe.Subnets)
	}
	env, _ := os.ReadFile(filepath.Join(dir, "tessera.env"))
	hash := strings.TrimPrefix(strings.Split(string(env), "\n")[2], "TESSERA_API_PASSWORD_HASH=")
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(pass)) != nil {
		t.Error("the stored hash is not of the piped password")
	}
}

// At a terminal a refused answer is asked for again, offering the
// fallback, so the end of input cannot loop.
func TestTerminalSetupAsksAgain(t *testing.T) {
	check := func(v string) error { _, err := cleanAdminUser(v); return err }
	in := bufio.NewReader(strings.NewReader(strings.Repeat("a", 65) + "\nada\n"))
	if got, err := askChecked(in, true, "Admin username", "admin", "admin", check); err != nil || got != "ada" {
		t.Errorf("askChecked = %q, %v; want ada", got, err)
	}
	eof := bufio.NewReader(strings.NewReader(""))
	if got, err := askChecked(eof, true, "Admin username", strings.Repeat("a", 65), "admin", check); err != nil || got != "admin" {
		t.Errorf("askChecked at end of input with a refused default = %q, %v; want admin", got, err)
	}
	stubTerminal(t, false)
	in = bufio.NewReader(strings.NewReader("ada\nsynthetic-pass-1\n"))
	_, _ = askChecked(in, false, "Admin username", "", "", check)
	if got := askPassword(in, "Admin password"); got != "synthetic-pass-1" {
		t.Errorf("askPassword = %q, want the next piped line", got)
	}
}

// Flags get the same checks: a subnet that is not a prefix, or a control
// character in an interface or URL, stops setup before it writes.
func TestSetupFlagsAreChecked(t *testing.T) {
	base := []string{"-non-interactive", "-admin-password", "synthetic-pass-1", "-interface", "lo0"}
	for name, extra := range map[string][]string{
		"subnet comment": {"-probe-subnet", "192.0.2.0/24 # lab"},
		"subnet garbage": {"-probe-subnet", "garbage"},
		"subnet bracket": {"-probe-subnet", "192.0.2.0/24]"},
		"subnet mapping": {"-probe-subnet", "net: 192.0.2.0/24"},
		"subnet newline": {"-probe-subnet", "192.0.2.0/24\nsensor: {}"},
		"span newline":   {"-probe-subnet", "-", "-span", "eth1\n  enabled: true"},
		"unifi tab":      {"-probe-subnet", "-", "-unifi-url", "https://unifi.example.com/\tx"},
		"port":           {"-probe-subnet", "-", "-port", "0"},
		"bind":           {"-probe-subnet", "-", "-bind", "LAN"},
	} {
		dir := t.TempDir()
		err := cmdSetup(append(append([]string{"-config", filepath.Join(dir, "c.yaml"), "-env", filepath.Join(dir, "e.env")}, base...), extra...))
		if err == nil {
			t.Errorf("%s: setup accepted it", name)
		}
		if entries, _ := os.ReadDir(dir); len(entries) > 0 {
			t.Errorf("%s: setup wrote %v", name, entries)
		}
	}
	for v, want := range map[string][]string{
		"":                               nil,
		"192.0.2.0/24":                   {"192.0.2.0/24"},
		" 192.0.2.0/24 ,198.51.100.0/24": {"192.0.2.0/24", "198.51.100.0/24"},
		"2001:db8::/32":                  {"2001:db8::/32"},
	} {
		got, err := parseSubnets(v)
		if err != nil || strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("parseSubnets(%q) = %q, %v; want %q", v, got, err, want)
		}
	}
}
