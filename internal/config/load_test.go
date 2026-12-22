package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tessera.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestSetupTokenOnByDefault: 2.0 asks a new install for the one-time setup
// token unless the config turns it off; a config that does is honored.
func TestSetupTokenOnByDefault(t *testing.T) {
	if !Default().API.RequireSetupToken {
		t.Error("require_setup_token defaults to false; 2.0 turns it on")
	}
	c, err := Load(writeTemp(t, "api:\n  listen_addr: 127.0.0.1:10404\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.API.RequireSetupToken {
		t.Error("a config without the key turned the setup token off")
	}
	c, err = Load(writeTemp(t, "api:\n  require_setup_token: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.API.RequireSetupToken {
		t.Error("require_setup_token: false was ignored")
	}
}

func TestLoadDefaultsAndOverlay(t *testing.T) {
	p := writeTemp(t, `
storage:
  driver: sqlite
  dsn: test.db
unifi:
  poll_interval: 10m
`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.DSN != "test.db" {
		t.Errorf("dsn override not applied: %q", cfg.Storage.DSN)
	}
	// Defaults survive where the file is silent.
	if cfg.Fingerbank.Enabled {
		t.Error("fingerbank should default to disabled (privacy)")
	}
	if cfg.Fingerbank.Rate.MaxPerHour != 250 {
		t.Errorf("default fingerbank rate not applied: %d", cfg.Fingerbank.Rate.MaxPerHour)
	}
	if cfg.UniFi.PollInterval.Minutes() != 10 {
		t.Errorf("poll_interval override not applied: %v", cfg.UniFi.PollInterval)
	}
}

func TestSecretsComeFromEnvOnly(t *testing.T) {
	// A secret-looking value placed in the FILE must NOT populate Secrets.
	p := writeTemp(t, `
storage: {driver: sqlite, dsn: test.db}
`)
	t.Setenv(EnvUniFiPassword, "from-env")
	t.Setenv(EnvFingerbankKey, "fb-key")
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Secrets.UniFiPassword != "from-env" {
		t.Errorf("expected secret from env, got %q", cfg.Secrets.UniFiPassword)
	}
	if cfg.Secrets.FingerbankKey != "fb-key" {
		t.Errorf("expected fingerbank key from env, got %q", cfg.Secrets.FingerbankKey)
	}
}

func TestValidateRejectsUnscopedProbe(t *testing.T) {
	// §4.2: active prober enabled with no subnets must be rejected.
	p := writeTemp(t, `
storage: {driver: sqlite, dsn: test.db}
active_probe:
  enabled: true
  subnets: []
`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected validation error for unscoped active probe")
	}
}

func TestSensorEnabledGating(t *testing.T) {
	// Default off: sources may be listed as templates without capturing.
	p := writeTemp(t, `
storage: {driver: sqlite, dsn: test.db}
sensor:
  sources:
    - {kind: span, nic: eth1}
`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sensor.Enabled {
		t.Error("sensor should default to disabled")
	}

	// Enabled with no sources is a misconfiguration.
	bad := writeTemp(t, `
storage: {driver: sqlite, dsn: test.db}
sensor:
  enabled: true
  sources: []
`)
	if _, err := Load(bad); err == nil {
		t.Error("sensor.enabled=true with no sources should be rejected")
	}

	// Enabled with a source is fine.
	ok := writeTemp(t, `
storage: {driver: sqlite, dsn: test.db}
sensor:
  enabled: true
  sources:
    - {kind: interface, nic: eth0}
`)
	if _, err := Load(ok); err != nil {
		t.Errorf("enabled sensor with a source should load: %v", err)
	}
}

func TestLoadMissingFileUsesDefaults(t *testing.T) {
	// A non-existent config path must NOT error — the daemon runs on defaults
	// (everything else is configured in the UI).
	cfg, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	if err != nil {
		t.Fatalf("missing config should load defaults, got error: %v", err)
	}
	if cfg.API.ListenAddr != "0.0.0.0:10404" {
		t.Errorf("default listen_addr = %q, want 0.0.0.0:10404", cfg.API.ListenAddr)
	}
	// A present-but-malformed file is still an error.
	bad := writeTemp(t, "api: { this is : not valid : yaml ]")
	if _, err := Load(bad); err == nil {
		t.Error("malformed config should error")
	}
}

func TestValidateRejectsUnknownDriver(t *testing.T) {
	p := writeTemp(t, `
storage: {driver: mysql, dsn: x}
`)
	if _, err := Load(p); err == nil {
		t.Fatal("expected validation error for unsupported driver")
	}
}

func TestProxmoxNormalizeLegacy(t *testing.T) {
	// A pre-multi-instance config with the old top-level base_url should migrate
	// into Instances[0] with token auth.
	p := &Proxmox{Enabled: true, BaseURL: "https://pve.lan:8006", VerifyTLS: true}
	p.Normalize()
	if len(p.Instances) != 1 {
		t.Fatalf("got %d instances, want 1", len(p.Instances))
	}
	if p.Instances[0].BaseURL != "https://pve.lan:8006" || !p.Instances[0].VerifyTLS || p.Instances[0].AuthMode != "token" {
		t.Fatalf("bad migration: %+v", p.Instances[0])
	}
}

func TestProxmoxNormalizeCapAndDefault(t *testing.T) {
	p := &Proxmox{}
	for i := 0; i < 8; i++ {
		p.Instances = append(p.Instances, ProxmoxInstance{BaseURL: "https://h"})
	}
	p.Normalize()
	if len(p.Instances) != MaxProxmoxInstances {
		t.Fatalf("got %d instances, want cap %d", len(p.Instances), MaxProxmoxInstances)
	}
	for i, inst := range p.Instances {
		if inst.AuthMode != "token" {
			t.Errorf("instance %d auth_mode = %q, want defaulted to token", i, inst.AuthMode)
		}
	}
}

func TestValidateDNSServerHalfConfigured(t *testing.T) {
	base := func() Config {
		c := Default()
		c.Storage.Driver, c.Storage.DSN = "sqlite", "x.db"
		c.DNS.Enabled = true
		return c
	}
	// URL without a type → error.
	c := base()
	c.DNS.ServerURL = "http://dns.lan:3000"
	if err := c.Validate(); err == nil {
		t.Error("expected error for server_url without server_type")
	}
	// Type without a URL → error.
	c = base()
	c.DNS.ServerType = "adguard"
	if err := c.Validate(); err == nil {
		t.Error("expected error for server_type without server_url")
	}
	// Both set → ok.
	c = base()
	c.DNS.ServerType, c.DNS.ServerURL = "adguard", "http://dns.lan:3000"
	if err := c.Validate(); err != nil {
		t.Errorf("both set should validate: %v", err)
	}
	// Neither set (files-only) → ok.
	c = base()
	if err := c.Validate(); err != nil {
		t.Errorf("files-only DNS should validate: %v", err)
	}
	// Bogus type → error.
	c = base()
	c.DNS.ServerType, c.DNS.ServerURL = "bind9", "http://dns.lan"
	if err := c.Validate(); err == nil {
		t.Error("expected error for unknown server_type")
	}
}

// TestDefaultTCPPortsGateTheIdentityProbes pins the pairing between the default
// port list and the probes gated on it.
//
// This is a regression test for a failure mode rather than for a value. An
// identity probe never opens a port the TCP scan did not find, so deleting a
// port here does not break a test somewhere else — it silently switches the
// probe off, and the only symptom is an inventory that quietly stops reporting
// Windows releases or Proxmox versions. Naming the dependency here makes the
// removal fail loudly instead.
func TestDefaultTCPPortsGateTheIdentityProbes(t *testing.T) {
	gated := map[int]string{
		22:    "SSH banner → Linux distribution + release",
		445:   "NTLMSSP challenge → Windows release + build",
		3389:  "NTLMSSP challenge → Windows release + build (RDP transport)",
		8006:  "Proxmox VE login page → hypervisor identity + version",
		7000:  "AirPlay /info on a Mac → exact model + macOS release",
		49152: "AirPlay /info on an iOS device → exact model + iOS release",
		62078: "lockdownd → proves the iOS family (iPhone/iPad have no other tell)",
	}
	got := map[int]bool{}
	for _, p := range Default().ActiveProbe.TCPPorts {
		got[p] = true
	}
	for port, why := range gated {
		if !got[port] {
			t.Errorf("port %d missing from the default TCP ports — this silently disables: %s", port, why)
		}
	}
}

// An omitted tcp_ports keeps the defaults; an explicit empty list is honored as
// the operator saying so.
func TestTCPPortsOverlay(t *testing.T) {
	base := "storage:\n  driver: sqlite\n  dsn: test.db\n"

	cfg, err := Load(writeTemp(t, base))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ActiveProbe.TCPPorts) == 0 {
		t.Error("an omitted tcp_ports should keep the defaults")
	}

	cfg, err = Load(writeTemp(t, base+"active_probe:\n  tcp_ports: [22]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ActiveProbe.TCPPorts) != 1 || cfg.ActiveProbe.TCPPorts[0] != 22 {
		t.Errorf("tcp_ports override not applied: %v", cfg.ActiveProbe.TCPPorts)
	}

	cfg, err = Load(writeTemp(t, base+"active_probe:\n  tcp_ports: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ActiveProbe.TCPPorts) != 0 {
		t.Errorf("an explicit empty tcp_ports should scan nothing, got %v", cfg.ActiveProbe.TCPPorts)
	}
}

// The collapse window must outlast stale_after with margin, or an accepted
// collapse would leave devices to go offline one by one after the warning.
func TestValidateCollapseWindowAgainstStaleAfter(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	c.Health.CollapseWindow = 26 * time.Hour
	if err := c.Validate(); err == nil {
		t.Error("a 26h window with a 24h stale_after validated")
	}
	c.Health.CollapseWindow, c.Reconcile.StaleAfter = 26*time.Hour, 12*time.Hour
	if err := c.Validate(); err != nil {
		t.Errorf("a 26h window with a 12h stale_after: %v", err)
	}
}

// Every config Tessera ships (the packaged minimal one, the annotated example
// the container image uses, and the demo) leaves the 2.0 defaults in place:
// first-run setup asks for the token, and suspected decoys wait for approval.
func TestShippedConfigsKeepTheDefaults(t *testing.T) {
	for _, name := range []string{"tessera.minimal.yaml", "tessera.example.yaml", "demo.yaml"} {
		c, err := Load(filepath.Join("..", "..", "configs", name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !c.API.RequireSetupToken {
			t.Errorf("%s turns the first-run setup token off", name)
		}
		if c.ActiveProbe.AutoExcludeSuspectedDecoys {
			t.Errorf("%s auto-approves suspected decoys", name)
		}
	}
}

// Downloading Ubiquiti's device list is opt-in: off unless a config or the
// settings turn it on.
func TestDeviceListDownloadIsOptIn(t *testing.T) {
	if Default().UniFi.DeviceList {
		t.Error("unifi.device_list defaults to on")
	}
	for _, name := range []string{"tessera.minimal.yaml", "tessera.example.yaml", "demo.yaml"} {
		c, err := Load(filepath.Join("..", "..", "configs", name))
		if err != nil {
			t.Fatal(err)
		}
		if c.UniFi.DeviceList {
			t.Errorf("%s turns the device list download on", name)
		}
	}
}
