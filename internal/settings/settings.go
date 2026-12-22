// Package settings makes a subset of configuration runtime-editable via the UI
// (§M10), persisted in the database and overlaid on the file config. Non-secret
// values are stored as one JSON document; secret credentials are stored in
// separate rows, encrypted with the master key (secret.Cipher).
package settings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
)

// Store is the key/value persistence the service needs.
type Store interface {
	SettingGet(ctx context.Context, key string) (value string, ok bool, err error)
	SettingSet(ctx context.Context, key, value string, isSecret bool) error
}

const keyConfig = "config"

// secret row keys.
const (
	secUniFiUser  = "secret.unifi_username"
	secUniFiPass  = "secret.unifi_password"
	secUniFiKey   = "secret.unifi_api_key"
	secDNSToken   = "secret.dns_server_token"
	secSNMP       = "secret.snmp_community"
	secFingerbank = "secret.fingerbank_key"
	secAlertURL   = "secret.alert_webhook_url"
)

// Per-instance Proxmox secret keys. Instance 0 keeps the legacy un-suffixed key
// so a single-instance config configured before the multi-instance upgrade still
// decrypts.
func secProxmoxToken(i int) string {
	if i == 0 {
		return "secret.proxmox_token"
	}
	return fmt.Sprintf("secret.proxmox_token_%d", i)
}

func secProxmoxPassword(i int) string {
	if i == 0 {
		return "secret.proxmox_password"
	}
	return fmt.Sprintf("secret.proxmox_password_%d", i)
}

// Editable is the UI-editable surface of the configuration (non-secret).
type Editable struct {
	// A tls_enabled field stored before 2.0 was never applied (TLS comes
	// from api.tls in the file); reading it is harmless and it is dropped at
	// the next save.
	APIListenAddr string `json:"api_listen_addr"`

	UniFiEnabled    bool   `json:"unifi_enabled"`
	UniFiBaseURL    string `json:"unifi_base_url"`
	UniFiPathPrefix string `json:"unifi_path_prefix"`
	UniFiSite       string `json:"unifi_site"`
	UniFiVerifyTLS  bool   `json:"unifi_verify_tls"`
	// UniFiDeviceList opts in to downloading Ubiquiti's public device list.
	UniFiDeviceList bool `json:"unifi_device_list"`

	ProxmoxEnabled   bool                     `json:"proxmox_enabled"`
	ProxmoxInstances []config.ProxmoxInstance `json:"proxmox_instances"`
	// Deprecated single-instance fields (migrated into ProxmoxInstances[0]).
	ProxmoxBaseURL   string `json:"proxmox_base_url,omitempty"`
	ProxmoxVerifyTLS bool   `json:"proxmox_verify_tls,omitempty"`

	FingerbankEnabled bool   `json:"fingerbank_enabled"`
	FingerbankMode    string `json:"fingerbank_mode"`

	ActiveProbeEnabled   bool     `json:"active_probe_enabled"`
	ActiveProbeSubnets   []string `json:"active_probe_subnets"`
	ActiveProbeTCPPorts  []int    `json:"active_probe_tcp_ports"`
	ActiveProbeUDPPorts  []int    `json:"active_probe_udp_ports"`
	ActiveProbeICMP      bool     `json:"active_probe_icmp"`
	ActiveProbeInterface string   `json:"active_probe_interface"`
	// ActiveProbeIntervalMinutes is how often the sweep runs (2.0 U7). Zero,
	// as in a document saved before it existed, keeps the configured value.
	ActiveProbeIntervalMinutes int      `json:"active_probe_interval_minutes,omitempty"`
	SNMPCommunities            []string `json:"snmp_communities"` // visible, multi-valued (low-sensitivity, operator-managed)

	SensorEnabled bool `json:"sensor_enabled"`

	// DHCP lease ingestion (dnsmasq-family lease files).
	DHCPEnabled    bool     `json:"dhcp_enabled"`
	DHCPLeaseFiles []string `json:"dhcp_lease_files"`

	// DNS records ingestion (local files + one DNS-server API).
	DNSEnabled    bool     `json:"dns_enabled"`
	DNSHostsFiles []string `json:"dns_hosts_files"`
	DNSServerType string   `json:"dns_server_type"` // adguard | pihole | technitium
	DNSServerURL  string   `json:"dns_server_url"`
	DNSServerUser string   `json:"dns_server_user"`

	// Auto-prune dormant devices (off by default; days default 30).
	ForgetDormantEnabled bool `json:"forget_dormant_enabled"`
	ForgetDormantDays    int  `json:"forget_dormant_days"`

	// Alerts (the webhook URL itself is a secret; see SecretsInput.AlertURL).
	AlertsEnabled     bool   `json:"alerts_enabled"`
	AlertsKind        string `json:"alerts_kind"`
	AlertNewDevice    bool   `json:"alert_new_device"`
	AlertOffline      bool   `json:"alert_offline"`
	AlertOnline       bool   `json:"alert_online"`
	AlertIPChanged    bool   `json:"alert_ip_changed"`
	AlertConflict     bool   `json:"alert_conflict"`
	AlertRiskyService bool   `json:"alert_risky_service"`

	// Discovery techniques (per-protocol toggles; all default on). Passive_*
	// apply when the sensor is enabled; the rest when the active prober is.
	DiscPassiveARP       bool `json:"disc_passive_arp"`
	DiscPassiveDHCP      bool `json:"disc_passive_dhcp"`
	DiscPassiveMDNS      bool `json:"disc_passive_mdns"`
	DiscPassiveSSDP      bool `json:"disc_passive_ssdp"`
	DiscPassiveNetBIOS   bool `json:"disc_passive_netbios"`
	DiscActiveICMP       bool `json:"disc_active_icmp"`
	DiscActiveTCP        bool `json:"disc_active_tcp"`
	DiscActiveUDP        bool `json:"disc_active_udp"`
	DiscActiveBanners    bool `json:"disc_active_banners"`
	DiscActiveReverseDNS bool `json:"disc_active_reverse_dns"`
	DiscActiveARPTable   bool `json:"disc_active_arp_table"`
	DiscActiveSNMP       bool `json:"disc_active_snmp"`
	DiscActiveMDNS       bool `json:"disc_active_mdns"`
	DiscActiveMedia      bool `json:"disc_active_media"`
	DiscActiveNTLM       bool `json:"disc_active_ntlm"`
	DiscActiveProxmox    bool `json:"disc_active_proxmox"`
	DiscActiveESPHome    bool `json:"disc_active_esphome"`
	// A pointer so a settings document saved before 2.0 E4, which has no such
	// key, leaves the identity probes at their default (on) rather than off.
	DiscActiveIdentity *bool `json:"disc_active_identity,omitempty"`
	DiscTCPBehavioral  bool  `json:"disc_tcp_behavioral"`
	DiscThoroughWake   bool  `json:"disc_thorough_wake"`
}

// SecretsInput carries secret values from the UI. An absent field leaves the
// stored value as it is; a present one replaces it, and an empty string
// clears it (the Clear button in Settings).
type SecretsInput struct {
	UniFiUsername    *string                             `json:"unifi_username,omitempty"`
	UniFiPassword    *string                             `json:"unifi_password,omitempty"`
	UniFiAPIKey      *string                             `json:"unifi_api_key,omitempty"`
	ProxmoxTokens    [config.MaxProxmoxInstances]*string `json:"proxmox_tokens,omitempty"`
	ProxmoxPasswords [config.MaxProxmoxInstances]*string `json:"proxmox_passwords,omitempty"`
	DNSServerToken   *string                             `json:"dns_server_token,omitempty"`
	SNMPCommunity    *string                             `json:"snmp_community,omitempty"`
	FingerbankKey    *string                             `json:"fingerbank_key,omitempty"`
	AlertURL         *string                             `json:"alert_url,omitempty"`
}

// SecretFlags reports which secrets are currently set (without revealing them).
type SecretFlags struct {
	UniFiUsername    bool                             `json:"unifi_username_set"`
	UniFiPassword    bool                             `json:"unifi_password_set"`
	UniFiAPIKey      bool                             `json:"unifi_api_key_set"`
	ProxmoxTokens    [config.MaxProxmoxInstances]bool `json:"proxmox_tokens_set"`
	ProxmoxPasswords [config.MaxProxmoxInstances]bool `json:"proxmox_passwords_set"`
	DNSServerToken   bool                             `json:"dns_server_token_set"`
	SNMPCommunity    bool                             `json:"snmp_community_set"`
	FingerbankKey    bool                             `json:"fingerbank_key_set"`
	AlertURL         bool                             `json:"alert_url_set"`
}

// Service reads/writes the editable settings, applying encryption for secrets.
type Service struct {
	store  Store
	cipher *secret.Cipher
}

func New(store Store, cipher *secret.Cipher) *Service {
	return &Service{store: store, cipher: cipher}
}

// CanStoreSecrets reports whether a master key is configured (secrets editable).
func (s *Service) CanStoreSecrets() bool { return s.cipher.Enabled() }

// Effective overlays the persisted settings onto base and returns the config the
// daemon should run with (including decrypted secrets in cfg.Secrets).
func (s *Service) Effective(ctx context.Context, base config.Config) (config.Config, error) {
	if raw, ok, err := s.store.SettingGet(ctx, keyConfig); err != nil {
		return base, err
	} else if ok && raw != "" {
		var e Editable
		err := json.Unmarshal([]byte(raw), &e)
		var typeErr *json.UnmarshalTypeError
		switch {
		case err == nil:
			dropInvalidElements(&e)
			applyEditable(&base, e)
		case errors.As(err, &typeErr):
			// The decoder fills every other field and leaves this one at its
			// zero value, which applyEditable treats as "off" or "keep the
			// file's"; safeFallbacks turns a mistyped security switch back
			// on. Applying the rest keeps the operator's settings; the old
			// behavior dropped all of them, silently, and ran on the config
			// file alone.
			slog.Warn("settings: a stored setting has the wrong type and was ignored; the others apply",
				"field", typeErr.Field, "want", typeErr.Type.String(), "got", typeErr.Value)
			safeFallbacks(&e, []byte(raw), base)
			dropInvalidElements(&e)
			applyEditable(&base, e)
		default:
			slog.Error("settings: the stored settings are not valid JSON and were ignored; running on the config file alone", "err", err)
		}
	}
	// Decrypt secret overrides (DB wins over env when set).
	dsts := map[string]*string{
		secUniFiUser: &base.Secrets.UniFiUsername, secUniFiPass: &base.Secrets.UniFiPassword,
		secUniFiKey: &base.Secrets.UniFiAPIKey, secDNSToken: &base.Secrets.DNSServerToken,
		secSNMP: &base.Secrets.SNMPCommunity, secFingerbank: &base.Secrets.FingerbankKey, secAlertURL: &base.Secrets.AlertWebhookURL,
	}
	for i := 0; i < config.MaxProxmoxInstances; i++ {
		dsts[secProxmoxToken(i)] = &base.Secrets.ProxmoxTokens[i]
		dsts[secProxmoxPassword(i)] = &base.Secrets.ProxmoxPasswords[i]
	}
	for key, dst := range dsts {
		if v, ok, _ := s.store.SettingGet(ctx, key); ok && v != "" {
			if plain, err := s.cipher.Open(v); err == nil && plain != "" {
				*dst = plain
			} else if err != nil {
				// A stored secret that won't decrypt (typically a restored backup
				// from another server with a different master key). Don't silently
				// drop it — that turns into "the UniFi poller just stopped working".
				slog.Warn("settings: stored secret could not be decrypted — check the master key (secret.key)", "key", key)
			}
		}
	}
	return base, nil
}

// safeFallbacks repairs, after a decode with a type error, the settings for
// which the zero value is the unsafe one. Every Editable bool is an "on"
// switch whose zero (off) is safe, except certificate verification: a
// mistyped verify_tls keeps the config file's value for the controller, and
// is on for a Proxmox instance.
func safeFallbacks(e *Editable, raw []byte, base config.Config) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return
	}
	isBool := func(v json.RawMessage) bool {
		var b bool
		return json.Unmarshal(v, &b) == nil
	}
	if v, ok := fields["unifi_verify_tls"]; ok && !isBool(v) {
		e.UniFiVerifyTLS = base.UniFi.VerifyTLS
		slog.Warn("settings: unifi_verify_tls has the wrong type; keeping the config file's value")
	}
	if v, ok := fields["proxmox_verify_tls"]; ok && !isBool(v) {
		e.ProxmoxVerifyTLS = true
		slog.Warn("settings: proxmox_verify_tls has the wrong type; verifying certificates")
	}
	var insts []map[string]json.RawMessage
	_ = json.Unmarshal(fields["proxmox_instances"], &insts)
	for i, in := range insts {
		if v, ok := in["verify_tls"]; ok && !isBool(v) && i < len(e.ProxmoxInstances) {
			e.ProxmoxInstances[i].VerifyTLS = true
			slog.Warn("settings: a Proxmox instance's verify_tls has the wrong type; verifying certificates", "instance", i)
		}
	}
}

// dropInvalidElements removes list entries that cannot be what they claim:
// empty strings, and ports outside 1-65535 (a mistyped element decodes as
// 0 or ""). Each removal is logged by setting name.
func dropInvalidElements(e *Editable) {
	strs := map[string]*[]string{
		"active_probe_subnets": &e.ActiveProbeSubnets, "snmp_communities": &e.SNMPCommunities,
		"dhcp_lease_files": &e.DHCPLeaseFiles, "dns_hosts_files": &e.DNSHostsFiles,
	}
	for name, l := range strs {
		if *l == nil {
			continue
		}
		kept := (*l)[:0]
		for _, v := range *l {
			if strings.TrimSpace(v) != "" {
				kept = append(kept, v)
			}
		}
		if n := len(*l) - len(kept); n > 0 {
			slog.Warn("settings: dropped empty or mistyped entries from a stored list", "setting", name, "dropped", n)
		}
		*l = kept
	}
	ports := map[string]*[]int{"active_probe_tcp_ports": &e.ActiveProbeTCPPorts, "active_probe_udp_ports": &e.ActiveProbeUDPPorts}
	for name, l := range ports {
		if *l == nil {
			continue
		}
		kept := (*l)[:0]
		for _, p := range *l {
			if p >= 1 && p <= 65535 {
				kept = append(kept, p)
			}
		}
		if n := len(*l) - len(kept); n > 0 {
			slog.Warn("settings: dropped invalid ports from a stored list", "setting", name, "dropped", n)
		}
		*l = kept
	}
}

// DecryptFailures counts persisted secrets that fail to decrypt with the current
// master key (e.g. a backup restored onto a server with a different key).
func (s *Service) DecryptFailures(ctx context.Context) int {
	n := 0
	keys := []string{secUniFiUser, secUniFiPass, secUniFiKey, secDNSToken, secSNMP, secFingerbank, secAlertURL}
	for i := 0; i < config.MaxProxmoxInstances; i++ {
		keys = append(keys, secProxmoxToken(i), secProxmoxPassword(i))
	}
	for _, key := range keys {
		if v, ok, _ := s.store.SettingGet(ctx, key); ok && v != "" {
			if _, err := s.cipher.Open(v); err != nil {
				n++
			}
		}
	}
	return n
}

// Current returns the editable view for the UI plus which secrets are set.
func (s *Service) Current(ctx context.Context, base config.Config) (Editable, SecretFlags, error) {
	eff, err := s.Effective(ctx, base)
	if err != nil {
		return Editable{}, SecretFlags{}, err
	}
	return extractEditable(eff), s.secretFlags(ctx), nil
}

// ErrInvalid marks a settings payload that was refused before it was stored.
var ErrInvalid = errors.New("invalid settings")

// Validate refuses a payload that would leave the instance unreachable. The
// editable settings are stored and applied as a whole, so an empty body is not
// "no change" — it is every field at its zero value, including a blank listen
// address, which binds a random port on every interface at the next start.
func (e Editable) Validate() error {
	host, port, err := net.SplitHostPort(e.APIListenAddr)
	if err != nil {
		return fmt.Errorf("%w: listen address must be host:port", ErrInvalid)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("%w: listen port must be 1-65535", ErrInvalid)
	}
	_ = host // empty host (":10404") is a legitimate all-interfaces bind
	// The scan fields are checked against what is in effect (CheckScan), so
	// a value saved before a rule existed never blocks an unrelated edit.
	return nil
}

// Sweep interval bounds. Shorter than five minutes is a lot of traffic for a
// home network; longer than four hours and a device the sweep alone sees can
// go stale between sweeps.
const (
	MinSweepMinutes = 5
	MaxSweepMinutes = 240
)

// SaveEditable persists the non-secret editable settings.
func (s *Service) SaveEditable(ctx context.Context, e Editable) error {
	if err := e.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return s.store.SettingSet(ctx, keyConfig, string(b), false)
}

// SaveSecrets encrypts and stores any provided secret fields.
func (s *Service) SaveSecrets(ctx context.Context, in SecretsInput) error {
	vals := map[string]*string{
		secUniFiUser: in.UniFiUsername, secUniFiPass: in.UniFiPassword, secUniFiKey: in.UniFiAPIKey,
		secDNSToken: in.DNSServerToken,
		secSNMP:     in.SNMPCommunity, secFingerbank: in.FingerbankKey, secAlertURL: in.AlertURL,
	}
	for i := 0; i < config.MaxProxmoxInstances; i++ {
		vals[secProxmoxToken(i)] = in.ProxmoxTokens[i]
		vals[secProxmoxPassword(i)] = in.ProxmoxPasswords[i]
	}
	for key, val := range vals {
		if val == nil {
			continue
		}
		enc, err := s.cipher.Seal(*val)
		if err != nil {
			return err
		}
		if err := s.store.SettingSet(ctx, key, enc, true); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) secretFlags(ctx context.Context) SecretFlags {
	isSet := func(k string) bool { v, ok, _ := s.store.SettingGet(ctx, k); return ok && v != "" }
	f := SecretFlags{
		UniFiUsername: isSet(secUniFiUser), UniFiPassword: isSet(secUniFiPass), UniFiAPIKey: isSet(secUniFiKey),
		DNSServerToken: isSet(secDNSToken),
		SNMPCommunity:  isSet(secSNMP), FingerbankKey: isSet(secFingerbank), AlertURL: isSet(secAlertURL),
	}
	for i := 0; i < config.MaxProxmoxInstances; i++ {
		f.ProxmoxTokens[i] = isSet(secProxmoxToken(i))
		f.ProxmoxPasswords[i] = isSet(secProxmoxPassword(i))
	}
	return f
}

// EnvSecretFlags reports which secrets the base configuration (the
// service's environment) supplies. A stored value overrides one of these;
// clearing the stored value brings it back, and Settings cannot change or
// clear it, so the UI says where it comes from.
func EnvSecretFlags(base config.Secrets) SecretFlags {
	f := SecretFlags{
		UniFiUsername: base.UniFiUsername != "", UniFiPassword: base.UniFiPassword != "", UniFiAPIKey: base.UniFiAPIKey != "",
		DNSServerToken: base.DNSServerToken != "", SNMPCommunity: base.SNMPCommunity != "",
		FingerbankKey: base.FingerbankKey != "", AlertURL: base.AlertWebhookURL != "",
	}
	for i := 0; i < config.MaxProxmoxInstances; i++ {
		f.ProxmoxTokens[i] = base.ProxmoxTokens[i] != ""
		f.ProxmoxPasswords[i] = base.ProxmoxPasswords[i] != ""
	}
	return f
}

// applyEditable overlays the editable values onto a config.Config.
func applyEditable(c *config.Config, e Editable) {
	// A blank address in a stored row predates validation; keep the configured
	// one rather than bind a random port.
	if e.APIListenAddr != "" {
		c.API.ListenAddr = e.APIListenAddr
	}
	c.UniFi.Enabled = e.UniFiEnabled
	c.UniFi.BaseURL = e.UniFiBaseURL
	c.UniFi.PathPrefix = e.UniFiPathPrefix
	c.UniFi.Site = e.UniFiSite
	c.UniFi.VerifyTLS = e.UniFiVerifyTLS
	c.UniFi.DeviceList = e.UniFiDeviceList
	c.Proxmox.Enabled = e.ProxmoxEnabled
	c.Proxmox.Instances = e.ProxmoxInstances
	// Back-compat: a settings doc saved before multi-instance carried a single
	// base URL — fold it into instance 0.
	if len(c.Proxmox.Instances) == 0 && e.ProxmoxBaseURL != "" {
		c.Proxmox.Instances = []config.ProxmoxInstance{{BaseURL: e.ProxmoxBaseURL, VerifyTLS: e.ProxmoxVerifyTLS, AuthMode: "token"}}
	}
	c.Proxmox.Normalize()
	c.Fingerbank.Enabled = e.FingerbankEnabled
	if e.FingerbankMode != "" {
		c.Fingerbank.Mode = e.FingerbankMode
	}
	c.ActiveProbe.Enabled = e.ActiveProbeEnabled
	c.ActiveProbe.Subnets = e.ActiveProbeSubnets
	if len(e.ActiveProbeTCPPorts) > 0 {
		c.ActiveProbe.TCPPorts = e.ActiveProbeTCPPorts
	}
	c.ActiveProbe.UDPPorts = e.ActiveProbeUDPPorts
	c.ActiveProbe.ICMP = e.ActiveProbeICMP
	c.ActiveProbe.Interface = e.ActiveProbeInterface
	if e.ActiveProbeIntervalMinutes > 0 {
		c.ActiveProbe.Rate.CycleInterval = time.Duration(e.ActiveProbeIntervalMinutes) * time.Minute
	}
	c.ActiveProbe.SNMPCommunities = e.SNMPCommunities
	c.Sensor.Enabled = e.SensorEnabled
	c.DHCP.Enabled = e.DHCPEnabled
	c.DHCP.LeaseFiles = e.DHCPLeaseFiles
	c.DNS.Enabled = e.DNSEnabled
	c.DNS.HostsFiles = e.DNSHostsFiles
	c.DNS.ServerType = e.DNSServerType
	c.DNS.ServerURL = e.DNSServerURL
	c.DNS.ServerUser = e.DNSServerUser
	c.Reconcile.ForgetDormantEnabled = e.ForgetDormantEnabled
	if e.ForgetDormantDays > 0 {
		c.Reconcile.ForgetDormantDays = e.ForgetDormantDays
	}
	c.Alerts = config.Alerts{
		Enabled: e.AlertsEnabled, Kind: e.AlertsKind,
		NewDevice: e.AlertNewDevice, Offline: e.AlertOffline, Online: e.AlertOnline,
		IPChanged: e.AlertIPChanged, Conflict: e.AlertConflict, RiskyService: e.AlertRiskyService,
	}

	b := func(v bool) *bool { return &v }
	c.Discovery = config.Discovery{
		PassiveARP: b(e.DiscPassiveARP), PassiveDHCP: b(e.DiscPassiveDHCP), PassiveMDNS: b(e.DiscPassiveMDNS),
		PassiveSSDP: b(e.DiscPassiveSSDP), PassiveNetBIOS: b(e.DiscPassiveNetBIOS),
		ActiveICMP: b(e.DiscActiveICMP), ActiveTCP: b(e.DiscActiveTCP), ActiveUDP: b(e.DiscActiveUDP),
		ActiveBanners:    b(e.DiscActiveBanners),
		ActiveReverseDNS: b(e.DiscActiveReverseDNS), ActiveARPTable: b(e.DiscActiveARPTable),
		ActiveSNMP: b(e.DiscActiveSNMP), ActiveMDNS: b(e.DiscActiveMDNS), ActiveMedia: b(e.DiscActiveMedia),
		ActiveNTLM: b(e.DiscActiveNTLM), ActiveProxmox: b(e.DiscActiveProxmox), ActiveESPHome: b(e.DiscActiveESPHome),
		ActiveIdentity: e.DiscActiveIdentity,
		TCPBehavioral:  b(e.DiscTCPBehavioral), ThoroughWake: b(e.DiscThoroughWake),
	}
}

func extractEditable(c config.Config) Editable {
	d := c.Discovery.Resolve()
	identity := d.ActiveIdentity
	return Editable{
		APIListenAddr:              c.API.ListenAddr,
		UniFiEnabled:               c.UniFi.Enabled,
		UniFiBaseURL:               c.UniFi.BaseURL,
		UniFiPathPrefix:            c.UniFi.PathPrefix,
		UniFiSite:                  c.UniFi.Site,
		UniFiVerifyTLS:             c.UniFi.VerifyTLS,
		UniFiDeviceList:            c.UniFi.DeviceList,
		ProxmoxEnabled:             c.Proxmox.Enabled,
		ProxmoxInstances:           c.Proxmox.Instances,
		FingerbankEnabled:          c.Fingerbank.Enabled,
		FingerbankMode:             c.Fingerbank.Mode,
		ActiveProbeEnabled:         c.ActiveProbe.Enabled,
		ActiveProbeSubnets:         c.ActiveProbe.Subnets,
		ActiveProbeTCPPorts:        c.ActiveProbe.TCPPorts,
		ActiveProbeUDPPorts:        c.ActiveProbe.UDPPorts,
		ActiveProbeICMP:            c.ActiveProbe.ICMP,
		ActiveProbeInterface:       c.ActiveProbe.Interface,
		ActiveProbeIntervalMinutes: int(c.ActiveProbe.Rate.CycleInterval / time.Minute),
		SNMPCommunities:            c.ActiveProbe.SNMPCommunities,
		AlertsEnabled:              c.Alerts.Enabled,
		AlertsKind:                 c.Alerts.Kind,
		AlertNewDevice:             c.Alerts.NewDevice,
		AlertOffline:               c.Alerts.Offline,
		AlertOnline:                c.Alerts.Online,
		AlertIPChanged:             c.Alerts.IPChanged,
		AlertConflict:              c.Alerts.Conflict,
		AlertRiskyService:          c.Alerts.RiskyService,
		SensorEnabled:              c.Sensor.Enabled,

		DHCPEnabled:    c.DHCP.Enabled,
		DHCPLeaseFiles: c.DHCP.LeaseFiles,

		DNSEnabled:    c.DNS.Enabled,
		DNSHostsFiles: c.DNS.HostsFiles,
		DNSServerType: c.DNS.ServerType,
		DNSServerURL:  c.DNS.ServerURL,
		DNSServerUser: c.DNS.ServerUser,

		ForgetDormantEnabled: c.Reconcile.ForgetDormantEnabled,
		ForgetDormantDays:    c.Reconcile.ForgetDormantDays,

		DiscPassiveARP:       d.PassiveARP,
		DiscPassiveDHCP:      d.PassiveDHCP,
		DiscPassiveMDNS:      d.PassiveMDNS,
		DiscPassiveSSDP:      d.PassiveSSDP,
		DiscPassiveNetBIOS:   d.PassiveNetBIOS,
		DiscActiveICMP:       d.ActiveICMP,
		DiscActiveTCP:        d.ActiveTCP,
		DiscActiveUDP:        d.ActiveUDP,
		DiscActiveBanners:    d.ActiveBanners,
		DiscActiveReverseDNS: d.ActiveReverseDNS,
		DiscActiveARPTable:   d.ActiveARPTable,
		DiscActiveSNMP:       d.ActiveSNMP,
		DiscActiveMDNS:       d.ActiveMDNS,
		DiscActiveMedia:      d.ActiveMedia,
		DiscActiveNTLM:       d.ActiveNTLM,
		DiscActiveProxmox:    d.ActiveProxmox,
		DiscActiveESPHome:    d.ActiveESPHome,
		DiscActiveIdentity:   &identity,
		DiscTCPBehavioral:    d.TCPBehavioral,
		DiscThoroughWake:     d.ThoroughWake,
	}
}
