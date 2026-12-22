// Command neutralize-db makes a COPY of a Tessera database safe to open in a
// sandbox: nothing it configures can send a packet, call a webhook or reach a
// controller, and it listens on loopback only.
//
//	go run ./tools/qa/neutralize-db -db /path/to/copy.db [-port 18404]
//	go run ./tools/qa/neutralize-db -db /path/to/copy.db -check
//
// It rewrites the stored settings (the "config" row, which overrides the
// config file): the listen address becomes 127.0.0.1 on a port other than
// 10404; every collector, scan technique, alert and the UniFi device list
// download is turned off; scan ranges, controller, Proxmox and DNS addresses,
// SNMP communities and file paths are emptied. It deletes every stored secret
// (controller, Proxmox, DNS, SNMP and Fingerbank credentials and the webhook
// URL), every API token and every session.
//
// It then verifies the result and prints counts and key names only, never a
// value. It exits non-zero if anything that could send traffic is still on.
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
	"sort"
	"strconv"
	"strings"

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
	db, err := sql.Open("sqlite", abs)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()
	if !*check {
		if err := neutralize(ctx, db, *port, out); err != nil {
			return err
		}
	}
	return verify(ctx, db, out)
}

// Settings keys (settings.Editable) emptied or set, beyond the bools.
var (
	emptyLists   = []string{"active_probe_subnets", "proxmox_instances", "snmp_communities", "dhcp_lease_files", "dns_hosts_files"}
	emptyStrings = []string{"unifi_base_url", "proxmox_base_url", "dns_server_url", "dns_server_user", "dns_server_type", "alerts_kind", "active_probe_interface"}
)

// trafficBool reports whether a boolean settings key can turn on something
// that sends traffic or calls out: every *_enabled switch, every scan
// technique, every alert, ICMP and the device list download. All are set off.
func trafficBool(k string) bool {
	return strings.HasSuffix(k, "_enabled") || strings.HasPrefix(k, "disc_") || strings.HasPrefix(k, "alert_") ||
		k == "active_probe_icmp" || k == "unifi_device_list"
}

// Keys the neutral settings always carry, so a copy with no stored config
// (or an older one) still overrides a config file that turns them on.
var alwaysOff = []string{
	"unifi_enabled", "proxmox_enabled", "fingerbank_enabled", "active_probe_enabled", "active_probe_icmp",
	"sensor_enabled", "dhcp_enabled", "dns_enabled", "alerts_enabled", "unifi_device_list",
}

func hasTable(ctx context.Context, db *sql.DB, name string) bool {
	var n int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n)
	return n > 0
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

	cfg := map[string]any{}
	var raw string
	switch err := tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='config'`).Scan(&raw); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	default:
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
				return fmt.Errorf("the stored config is not JSON: %w", err)
			}
		}
	}
	off := 0
	for k, v := range cfg {
		if b, ok := v.(bool); ok && trafficBool(k) {
			if b {
				off++
			}
			cfg[k] = false
		}
	}
	for _, k := range alwaysOff {
		cfg[k] = false
	}
	for _, k := range emptyLists {
		cfg[k] = []any{}
	}
	for _, k := range emptyStrings {
		cfg[k] = ""
	}
	cfg["fingerbank_mode"] = "off"
	cfg["api_listen_addr"] = "127.0.0.1:" + strconv.Itoa(port)
	b, err := json.Marshal(cfg)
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
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Fprintf(out, "neutralized: %d switches turned off, %d stored secrets, %d API tokens and %d sessions deleted; listening on 127.0.0.1:%d\n",
		off, secrets, tokens, sessions, port)
	return nil
}

func deleteCount(ctx context.Context, tx *sql.Tx, q string) (int64, error) {
	r, err := tx.ExecContext(ctx, q)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// verify checks the copy and prints what it found, key names and counts
// only. Any finding is an error.
func verify(ctx context.Context, db *sql.DB, out io.Writer) error {
	var problems []string
	if !hasTable(ctx, db, "settings") {
		return errors.New("no settings table to verify")
	}
	var raw string
	cfg := map[string]any{}
	if err := db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='config'`).Scan(&raw); err != nil {
		problems = append(problems, "no stored config row (the config file would decide what runs)")
	} else if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		problems = append(problems, "the stored config is not JSON")
	}
	var on []string
	for k, v := range cfg {
		if b, ok := v.(bool); ok && b && trafficBool(k) {
			on = append(on, k)
		}
	}
	for _, k := range alwaysOff {
		if _, ok := cfg[k]; !ok && len(cfg) > 0 {
			on = append(on, k+" (missing)")
		}
	}
	sort.Strings(on)
	if len(on) > 0 {
		problems = append(problems, "still on: "+strings.Join(on, ", "))
	}
	var set []string
	for _, k := range append(append([]string{}, emptyLists...), emptyStrings...) {
		switch v := cfg[k].(type) {
		case string:
			if v != "" {
				set = append(set, k)
			}
		case []any:
			if len(v) > 0 {
				set = append(set, k)
			}
		}
	}
	if m, _ := cfg["fingerbank_mode"].(string); m != "" && m != "off" {
		set = append(set, "fingerbank_mode")
	}
	sort.Strings(set)
	if len(set) > 0 {
		problems = append(problems, "still set: "+strings.Join(set, ", "))
	}
	addr, _ := cfg["api_listen_addr"].(string)
	if host, port, err := net.SplitHostPort(addr); err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || port == "10404" {
		problems = append(problems, "api_listen_addr is not loopback on a port other than 10404")
	}
	count := func(q string) int {
		var n int
		_ = db.QueryRowContext(ctx, q).Scan(&n)
		return n
	}
	secrets := count(`SELECT COUNT(*) FROM settings WHERE key LIKE 'secret.%' OR is_secret=1`)
	if secrets > 0 {
		problems = append(problems, fmt.Sprintf("%d stored secrets remain", secrets))
	}
	tokens, sessions := 0, 0
	if hasTable(ctx, db, "api_tokens") {
		tokens = count(`SELECT COUNT(*) FROM api_tokens`)
	}
	if hasTable(ctx, db, "sessions") {
		sessions = count(`SELECT COUNT(*) FROM sessions`)
	}
	if tokens > 0 {
		problems = append(problems, fmt.Sprintf("%d API tokens remain", tokens))
	}
	if sessions > 0 {
		problems = append(problems, fmt.Sprintf("%d sessions remain", sessions))
	}
	fmt.Fprintf(out, "verify: %d settings keys, %d traffic switches all off: %v, listen loopback: %v, secrets %d, API tokens %d, sessions %d\n",
		len(cfg), len(alwaysOff), len(on) == 0, !strings.Contains(strings.Join(problems, ";"), "api_listen_addr"), secrets, tokens, sessions)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(out, "  NOT SAFE: "+p)
		}
		return errors.New("the copy is not neutralized; do not open it with Tessera")
	}
	fmt.Fprintln(out, "verify: safe to open with a scratch -config (collectors off, scratch data directory)")
	return nil
}
