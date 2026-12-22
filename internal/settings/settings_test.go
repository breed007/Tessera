package settings

import (
	"context"
	"errors"
	"testing"

	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
)

// memStore is a trivial in-memory settings.Store for tests.
type memStore map[string]string

func (m memStore) SettingGet(_ context.Context, key string) (string, bool, error) {
	v, ok := m[key]
	return v, ok, nil
}
func (m memStore) SettingSet(_ context.Context, key, value string, _ bool) error {
	m[key] = value
	return nil
}

// TestProxmoxInstanceSecretAlignment locks the contract app.go relies on: an
// instance at index i must pair with the secret stored at index i, even when an
// interior slot is empty. This is the server half of the positional-secrets
// invariant (the UI must send instances positionally, never compacted).
func TestProxmoxInstanceSecretAlignment(t *testing.T) {
	cipher, err := secret.New(secret.GenerateKey())
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	store := memStore{}
	svc := New(store, cipher)
	ctx := context.Background()

	// Instances positioned at 0 and 2, with a deliberately-empty slot 1.
	ed := Editable{
		APIListenAddr:  "127.0.0.1:10404",
		ProxmoxEnabled: true,
		ProxmoxInstances: []config.ProxmoxInstance{
			{Name: "primary", BaseURL: "https://pve0.lan:8006", AuthMode: "token"},
			{}, // empty interior slot
			{Name: "lab", BaseURL: "https://pve2.lan:8006", AuthMode: "password", Username: "monitor@pve"},
		},
	}
	if err := svc.SaveEditable(ctx, ed); err != nil {
		t.Fatalf("SaveEditable: %v", err)
	}

	tok0, tok2 := "root@pam!t=aaa", "root@pam!t=ccc"
	pass2 := "s3cret-2"
	in := SecretsInput{}
	in.ProxmoxTokens[0] = &tok0
	in.ProxmoxTokens[2] = &tok2
	in.ProxmoxPasswords[2] = &pass2
	if err := svc.SaveSecrets(ctx, in); err != nil {
		t.Fatalf("SaveSecrets: %v", err)
	}

	eff, err := svc.Effective(ctx, config.Default())
	if err != nil {
		t.Fatalf("Effective: %v", err)
	}

	if got := len(eff.Proxmox.Instances); got != 3 {
		t.Fatalf("got %d instances, want 3 (interior gap preserved)", got)
	}
	if eff.Proxmox.Instances[0].BaseURL != "https://pve0.lan:8006" {
		t.Errorf("instance 0 = %+v", eff.Proxmox.Instances[0])
	}
	if eff.Proxmox.Instances[2].BaseURL != "https://pve2.lan:8006" {
		t.Errorf("instance 2 = %+v", eff.Proxmox.Instances[2])
	}
	// The crux: each instance's secret is read from its own index.
	if eff.Secrets.ProxmoxTokens[0] != tok0 {
		t.Errorf("token[0] = %q, want %q", eff.Secrets.ProxmoxTokens[0], tok0)
	}
	if eff.Secrets.ProxmoxTokens[2] != tok2 {
		t.Errorf("token[2] = %q, want %q", eff.Secrets.ProxmoxTokens[2], tok2)
	}
	if eff.Secrets.ProxmoxPasswords[2] != pass2 {
		t.Errorf("password[2] = %q, want %q", eff.Secrets.ProxmoxPasswords[2], pass2)
	}
	// The empty slot's secrets stay empty — nothing bled across from a neighbor.
	if eff.Secrets.ProxmoxTokens[1] != "" || eff.Secrets.ProxmoxPasswords[1] != "" {
		t.Errorf("interior slot 1 should have no secrets, got token=%q pass=%q",
			eff.Secrets.ProxmoxTokens[1], eff.Secrets.ProxmoxPasswords[1])
	}
}

// TestProxmoxLegacySecretKey verifies instance 0 still decrypts from the legacy
// un-suffixed secret key (back-compat with single-instance configs).
func TestProxmoxLegacySecretKey(t *testing.T) {
	if secProxmoxToken(0) != "secret.proxmox_token" {
		t.Errorf("instance 0 token key = %q, want legacy secret.proxmox_token", secProxmoxToken(0))
	}
	if secProxmoxToken(1) != "secret.proxmox_token_1" {
		t.Errorf("instance 1 token key = %q, want secret.proxmox_token_1", secProxmoxToken(1))
	}
}

// An empty payload is every field at its zero value, not "no change"; storing it
// would rebind the API to a random port on every interface.
func TestSaveEditableRefusesBlankListenAddr(t *testing.T) {
	cipher, err := secret.New(secret.GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	store := memStore{}
	svc := New(store, cipher)
	for _, addr := range []string{"", "10404", "host:", "host:0", "host:70000", "host:http"} {
		err := svc.SaveEditable(context.Background(), Editable{APIListenAddr: addr})
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("listen %q: err = %v, want ErrInvalid", addr, err)
		}
	}
	if len(store) != 0 {
		t.Errorf("a refused payload was stored: %v", store)
	}
	for _, addr := range []string{":10404", "0.0.0.0:10404", "[::1]:8080"} {
		if err := svc.SaveEditable(context.Background(), Editable{APIListenAddr: addr}); err != nil {
			t.Errorf("listen %q refused: %v", addr, err)
		}
	}

	// A blank address already in storage must not override the configured one.
	c := config.Default()
	want := c.API.ListenAddr
	applyEditable(&c, Editable{})
	if c.API.ListenAddr != want {
		t.Errorf("blank stored address overrode config: %q", c.API.ListenAddr)
	}
}

// The device list opt-in is saved and applied like any setting, and is off
// in a config that never mentions it.
func TestDeviceListSettingRoundTrips(t *testing.T) {
	c := config.Default()
	if extractEditable(c).UniFiDeviceList {
		t.Fatal("the device list opt-in is on by default")
	}
	e := extractEditable(c)
	e.UniFiDeviceList = true
	applyEditable(&c, e)
	if !c.UniFi.DeviceList || !extractEditable(c).UniFiDeviceList {
		t.Error("the device list opt-in did not round-trip")
	}
}

// One stored setting of the wrong type no longer throws away the rest: the
// others apply, and the bad one is left at its zero value. Through the 2.0
// betas the whole overlay was dropped and Tessera ran on the config file.
func TestMistypedSettingKeepsTheRest(t *testing.T) {
	ctx := context.Background()
	st := memStore{}
	if err := st.SettingSet(ctx, keyConfig, `{"unifi_enabled":false,"active_probe_enabled":false,"api_listen_addr":"127.0.0.1:18404","forget_dormant_days":"30"}`, false); err != nil {
		t.Fatal(err)
	}
	base := config.Default()
	base.UniFi.Enabled, base.ActiveProbe.Enabled = true, true
	cfg, err := New(st, nil).Effective(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UniFi.Enabled || cfg.ActiveProbe.Enabled || cfg.API.ListenAddr != "127.0.0.1:18404" {
		t.Errorf("the overlay was dropped: unifi=%v probe=%v listen=%q", cfg.UniFi.Enabled, cfg.ActiveProbe.Enabled, cfg.API.ListenAddr)
	}
}

// A mistyped certificate switch never turns verification off: the
// controller keeps the file's value, a Proxmox instance verifies.
func TestMistypedVerifyTLSStaysSafe(t *testing.T) {
	ctx := context.Background()
	st := memStore{}
	_ = st.SettingSet(ctx, keyConfig, `{"unifi_verify_tls":"no","proxmox_enabled":true,
	  "proxmox_instances":[{"base_url":"https://192.0.2.2:8006","verify_tls":"false"},{"base_url":"https://192.0.2.3:8006","verify_tls":false}]}`, false)
	base := config.Default()
	base.UniFi.VerifyTLS = true
	cfg, err := New(st, nil).Effective(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UniFi.VerifyTLS {
		t.Error("a mistyped unifi_verify_tls turned verification off")
	}
	if len(cfg.Proxmox.Instances) != 2 || !cfg.Proxmox.Instances[0].VerifyTLS || cfg.Proxmox.Instances[1].VerifyTLS {
		t.Errorf("proxmox instances: %+v; want the mistyped one verifying, the explicit false honored", cfg.Proxmox.Instances)
	}
}

// Mistyped or empty list entries are dropped, not kept as "" or 0.
func TestInvalidListEntriesAreDropped(t *testing.T) {
	ctx := context.Background()
	st := memStore{}
	_ = st.SettingSet(ctx, keyConfig, `{"active_probe_subnets":["192.0.2.0/24",""," "],"active_probe_tcp_ports":[22,"x",0,70000,443],"snmp_communities":["example",7]}`, false)
	cfg, err := New(st, nil).Effective(ctx, config.Default())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ActiveProbe.Subnets) != 1 || len(cfg.ActiveProbe.SNMPCommunities) != 1 {
		t.Errorf("subnets %q, communities %d", cfg.ActiveProbe.Subnets, len(cfg.ActiveProbe.SNMPCommunities))
	}
	if got := cfg.ActiveProbe.TCPPorts; len(got) != 2 || got[0] != 22 || got[1] != 443 {
		t.Errorf("ports %v, want [22 443]", got)
	}
}
