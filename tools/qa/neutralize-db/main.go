// Command neutralize-db makes a COPY of a Tessera database safe to open in a
// sandbox: nothing it configures can send a packet, call a webhook or reach a
// controller, and it listens on loopback only.
//
//	go run ./tools/qa/neutralize-db -db /path/to/copy.db [-port 18404]
//	go run ./tools/qa/neutralize-db -db /path/to/copy.db -check
//
// It rewrites the stored settings (the "config" row, which overrides the
// config file) through Tessera's own settings type, so no mistyped, unknown
// or differently cased key survives: the listen address becomes 127.0.0.1 on a port other than
// 10404; every collector, scan technique, alert and the UniFi device list
// download is turned off; scan ranges, controller, Proxmox and DNS addresses,
// SNMP communities and file paths are emptied. It deletes every stored secret
// (controller, Proxmox, DNS, SNMP and Fingerbank credentials and the webhook
// URL), every API token and every session.
//
// It then verifies the result by asking Tessera's own settings code what the
// copy would run with over a config file that turns everything on, and
// prints counts and key names only, never a value. It exits non-zero if
// anything that could send traffic is still on.
// -check verifies without changing anything.
//
// Run it first on every copy, before any Tessera binary opens it; the copy
// still needs a scratch -config with collectors off (docs/test-environment.md).
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
	"github.com/breed007/Tessera/internal/settings"
	"github.com/breed007/Tessera/internal/store/sqlite"

	_ "modernc.org/sqlite"
)

// livePrefix is the packaged data directory; the tool refuses to touch it.
const livePrefix = "/var/lib/tessera"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "neutralize-db: "+err.Error())
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("neutralize-db", flag.ContinueOnError)
	dbPath := fs.String("db", "", "the database COPY to neutralize (required)")
	port := fs.Int("port", 18404, "loopback port to listen on (not 10404)")
	check := fs.Bool("check", false, "verify only; change nothing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *dbPath == "" {
		return errors.New("-db is required")
	}
	if *port <= 0 || *port > 65535 || *port == 10404 {
		return fmt.Errorf("-port %d: use a port other than 10404", *port)
	}
	abs, err := filepath.Abs(*dbPath)
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	if abs == livePrefix || strings.HasPrefix(abs, livePrefix+"/") {
		return fmt.Errorf("%s is in the live data directory; copy it out first (sqlite3 .backup)", abs)
	}
	if fi, err := os.Stat(abs); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a database file", abs)
	}
	ctx := context.Background()
	if !*check {
		db, err := sql.Open("sqlite", abs)
		if err != nil {
			return err
		}
		err = neutralize(ctx, db, *port, out)
		db.Close()
		if err != nil {
			return err
		}
	}
	return verify(ctx, abs, out)
}

func hasTable(ctx context.Context, db *sql.DB, name string) bool {
	var n int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
	return n > 0
}

// safeEditable turns the stored settings into ones that cannot send traffic.
// It starts from what Tessera itself decodes (settings.Editable), so a
// mistyped, unknown or differently cased key cannot survive the rewrite:
// every bool is off, every address, range, community and file path empty.
func safeEditable(e settings.Editable, port int) settings.Editable {
	v := reflect.ValueOf(&e).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		switch {
		case f.Kind() == reflect.Bool:
			f.SetBool(false)
		case f.Kind() == reflect.Pointer && f.Type().Elem().Kind() == reflect.Bool:
			off := false
			f.Set(reflect.ValueOf(&off))
		}
	}
	e.APIListenAddr = "127.0.0.1:" + strconv.Itoa(port)
	e.UniFiBaseURL, e.ProxmoxBaseURL = "", ""
	e.ProxmoxInstances = []config.ProxmoxInstance{}
	e.ActiveProbeSubnets = []string{}
	e.ActiveProbeInterface = ""
	e.SNMPCommunities = []string{}
	e.DHCPLeaseFiles, e.DNSHostsFiles = []string{}, []string{}
	e.DNSServerType, e.DNSServerURL, e.DNSServerUser = "", "", ""
	e.FingerbankMode = "off"
	e.AlertsKind = ""
	return e
}

func neutralize(ctx context.Context, db *sql.DB, port int, out io.Writer) error {
	if !hasTable(ctx, db, "settings") {
		return errors.New("no settings table: this copy predates stored settings; neutralize the config file instead")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit

	var e settings.Editable
	var raw string
	dropped := 0
	switch err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='config'`).Scan(&raw); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	default:
		// A mistyped field leaves the rest decoded; a row that is not JSON
		// at all is replaced outright. Either way the result is rewritten.
		_ = json.Unmarshal([]byte(raw), &e)
		var m map[string]json.RawMessage
		_ = json.Unmarshal([]byte(raw), &m)
		canon := canonicalKeys()
		for k := range m {
			if !canon[k] {
				dropped++
			}
		}
	}
	b, err := json.Marshal(safeEditable(e, port))
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO settings (key, value, is_secret, updated_at) VALUES ('config', ?, 0, datetime('now'))
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, is_secret=0, updated_at=excluded.updated_at`, string(b)); err != nil {
		return err
	}
	secrets, err := deleteCount(ctx, tx, `DELETE FROM settings WHERE key LIKE 'secret.%' OR is_secret=1`)
	if err != nil {
		return err
	}
	var tokens, sessions int64
	if hasTable(ctx, db, "api_tokens") {
		if tokens, err = deleteCount(ctx, tx, `DELETE FROM api_tokens`); err != nil {
			return err
		}
	}
	if hasTable(ctx, db, "sessions") {
		if sessions, err = deleteCount(ctx, tx, `DELETE FROM sessions`); err != nil {
			return err
		}
	}
	// Authenticator keys are stored secrets too (2.1.0). Sealed with the
	// live host's key they cannot be read on a sandbox anyway, so clearing
	// them lets the copy's accounts sign in and set up a sandbox app.
	var twoStep int64
	if hasTable(ctx, db, "recovery_codes") {
		if twoStep, err = deleteCount(ctx, tx, `UPDATE users SET totp_secret = '' WHERE totp_secret != ''`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes`); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "neutralized: settings rewritten (%d unknown or non-canonical keys dropped), %d stored secrets, %d API tokens and %d sessions deleted, two-step sign-in cleared for %d accounts; listening on 127.0.0.1:%d\n",
		dropped, secrets, tokens, sessions, twoStep, port)
	return nil
}

func deleteCount(ctx context.Context, tx *sql.Tx, q string) (int64, error) {
	r, err := tx.ExecContext(ctx, q)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// canonicalKeys is every JSON key settings.Editable writes.
func canonicalKeys() map[string]bool {
	keys := map[string]bool{}
	t := reflect.TypeOf(settings.Editable{})
	for i := 0; i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
			keys[name] = true
		}
	}
	return keys
}

// everythingOn is a config file that turns on every source, scan, alert and
// download, with addresses filled in and listening on every interface: the
// worst file a copy might be opened with. Verification asks Tessera's own
// settings code what the copy's stored settings make of it.
func everythingOn() config.Config {
	c := config.Default()
	c.API.ListenAddr = "0.0.0.0:10404"
	c.UniFi.Enabled, c.UniFi.DeviceList, c.UniFi.BaseURL = true, true, "https://192.0.2.1"
	c.Proxmox.Enabled = true
	c.Proxmox.Instances = []config.ProxmoxInstance{{BaseURL: "https://192.0.2.2:8006", AuthMode: "token"}}
	c.Fingerbank.Enabled, c.Fingerbank.Mode = true, "api"
	c.ActiveProbe.Enabled, c.ActiveProbe.ICMP = true, true
	c.ActiveProbe.Subnets = []string{"192.0.2.0/24"}
	c.ActiveProbe.SNMPCommunities = []string{"example"}
	c.Sensor.Enabled = true
	c.DHCP.Enabled, c.DHCP.LeaseFiles = true, []string{"/example/leases"}
	c.DNS.Enabled, c.DNS.ServerType, c.DNS.ServerURL = true, "adguard", "http://192.0.2.53"
	c.DNS.HostsFiles = []string{"/example/hosts"}
	c.Alerts.Enabled, c.Alerts.Kind = true, "generic"
	return c
}

// unsafe lists, by setting name, what the effective configuration would
// still turn on or reach.
func unsafe(c config.Config) []string {
	var bad []string
	add := func(cond bool, name string) {
		if cond {
			bad = append(bad, name)
		}
	}
	add(c.UniFi.Enabled, "unifi_enabled")
	add(c.UniFi.DeviceList, "unifi_device_list")
	add(c.UniFi.BaseURL != "", "unifi_base_url")
	add(c.Proxmox.Enabled, "proxmox_enabled")
	add(len(c.Proxmox.Instances) > 0, "proxmox_instances")
	add(c.Fingerbank.Enabled, "fingerbank_enabled")
	add(c.Fingerbank.Mode != "off", "fingerbank_mode")
	add(c.ActiveProbe.Enabled, "active_probe_enabled")
	add(c.ActiveProbe.ICMP, "active_probe_icmp")
	add(len(c.ActiveProbe.Subnets) > 0, "active_probe_subnets")
	add(len(c.ActiveProbe.SNMPCommunities) > 0, "snmp_communities")
	add(c.Sensor.Enabled, "sensor_enabled")
	add(c.DHCP.Enabled, "dhcp_enabled")
	add(len(c.DHCP.LeaseFiles) > 0, "dhcp_lease_files")
	add(c.DNS.Enabled, "dns_enabled")
	add(c.DNS.ServerURL != "", "dns_server_url")
	add(len(c.DNS.HostsFiles) > 0, "dns_hosts_files")
	add(c.Alerts.Enabled, "alerts_enabled")
	host, port, err := net.SplitHostPort(c.API.ListenAddr)
	ip := net.ParseIP(host)
	add(err != nil || ip == nil || !ip.IsLoopback() || port == "10404", "api_listen_addr")
	return bad
}

// verify checks the copy and prints what it found, key names and counts
// only. Any finding is an error.
func verify(ctx context.Context, path string, out io.Writer) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	if !hasTable(ctx, db, "settings") {
		return errors.New("no settings table to verify")
	}
	var problems []string

	// The stored row must be exactly what Tessera reads: valid, every field
	// the right type, every key canonical. Anything else is decoded by rules
	// (case-insensitive keys, mistyped fields skipped) this check should not
	// have to second-guess.
	var raw string
	if err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='config'`).Scan(&raw); err != nil {
		problems = append(problems, "no stored config row (the config file would decide what runs)")
	} else {
		var e settings.Editable
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			problems = append(problems, "the stored config does not decode cleanly: "+typeProblem(err))
		}
		// Belt and braces: no switch that could send traffic is on, even
		// one that only matters while another is on (a scan technique with
		// scanning off).
		if on := switchesOn(e); len(on) > 0 {
			problems = append(problems, "stored switches on: "+strings.Join(on, ", "))
		}
		var m map[string]json.RawMessage
		_ = json.Unmarshal([]byte(raw), &m)
		canon := canonicalKeys()
		var odd []string
		for k := range m {
			if !canon[k] {
				odd = append(odd, k)
			}
		}
		sort.Strings(odd)
		if len(odd) > 0 {
			problems = append(problems, "unknown or non-canonical keys: "+strings.Join(odd, ", "))
		}
	}

	// What Tessera would run with over the worst possible config file.
	st, err := sqlite.OpenReadOnly(path)
	if err != nil {
		return err
	}
	defer st.Close()
	cipher, _ := secret.New(secret.GenerateKey())
	eff, err := settings.New(st, cipher).Effective(ctx, everythingOn())
	if err != nil {
		return err
	}
	on := unsafe(eff)
	if len(on) > 0 {
		problems = append(problems, "over a config file with everything on, still on or set: "+strings.Join(on, ", "))
	}

	count := func(q string) int {
		var n int
		_ = db.QueryRowContext(ctx, q).Scan(&n)
		return n
	}
	secrets := count(`SELECT COUNT(*) FROM settings WHERE key LIKE 'secret.%' OR is_secret=1`)
	tokens, sessions := 0, 0
	if hasTable(ctx, db, "api_tokens") {
		tokens = count(`SELECT COUNT(*) FROM api_tokens`)
	}
	if hasTable(ctx, db, "sessions") {
		sessions = count(`SELECT COUNT(*) FROM sessions`)
	}
	for _, c := range []struct {
		n    int
		what string
	}{{secrets, "stored secrets"}, {tokens, "API tokens"}, {sessions, "sessions"}} {
		if c.n > 0 {
			problems = append(problems, fmt.Sprintf("%d %s remain", c.n, c.what))
		}
	}
	fmt.Fprintf(out, "verify: effective settings over an everything-on file: %d still on; secrets %d, API tokens %d, sessions %d\n",
		len(on), secrets, tokens, sessions)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(out, "  NOT SAFE: "+p)
		}
		return errors.New("the copy is not neutralized; do not open it with Tessera")
	}
	fmt.Fprintln(out, "verify: safe to open with a scratch -config (collectors off, scratch data directory)")
	return nil
}

// trafficBool reports whether a boolean setting can turn on something that
// sends traffic or calls out: every *_enabled switch, every scan technique,
// every alert, ICMP and the device list download.
func trafficBool(k string) bool {
	return strings.HasSuffix(k, "_enabled") || strings.HasPrefix(k, "disc_") || strings.HasPrefix(k, "alert_") ||
		k == "active_probe_icmp" || k == "unifi_device_list"
}

// switchesOn lists the traffic switches on in e, by JSON key.
func switchesOn(e settings.Editable) []string {
	var on []string
	v, t := reflect.ValueOf(e), reflect.TypeOf(e)
	for i := 0; i < t.NumField(); i++ {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if !trafficBool(name) {
			continue
		}
		f := v.Field(i)
		if (f.Kind() == reflect.Bool && f.Bool()) || (f.Kind() == reflect.Pointer && !f.IsNil() && f.Elem().Kind() == reflect.Bool && f.Elem().Bool()) {
			on = append(on, name)
		}
	}
	sort.Strings(on)
	return on
}

// typeProblem names the field of a type error, never its value.
func typeProblem(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return "field " + te.Field + " is not a " + te.Type.String()
	}
	return "not valid JSON"
}
