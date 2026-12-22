// Package unifi is the read-only UniFi controller poller (§4.3). It is a
// goldmine of first-party data the wire can't give us: the switch port↔MAC
// table (→ topology), the configured networks (→ seed subnets), and UniFi's own
// client fingerprints (→ classification observations that corroborate or
// conflict with wire-derived ones). It NEVER writes to the controller and never
// requests secret fields (a read-only role hides WPA keys — that's fine, we want
// inventory, not secrets).
package unifi

import (
	"encoding/json"
	"strconv"
	"strings"
)

// envelope is the standard private-API response wrapper: {"meta":{...},"data":[...]}.
type envelope struct {
	Meta struct {
		RC  string `json:"rc"`
		Msg string `json:"msg"`
	} `json:"meta"`
	Data json.RawMessage `json:"data"`
}

// flexInt tolerates a JSON field that may arrive as a number or a quoted string
// (UniFi is inconsistent across versions/endpoints, e.g. vlan). A value that
// can't be parsed is simply left unset rather than failing the whole response.
type flexInt struct {
	Set bool
	Val int
}

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return nil // tolerate non-integer junk
	}
	f.Val, f.Set = n, true
	return nil
}

// clientDTO is a subset of a UniFi client record (stat/sta) — the fields we map
// to observations. We deliberately ignore everything else (no secrets here).
type clientDTO struct {
	MAC        string  `json:"mac"`
	IP         string  `json:"ip"`
	FixedIP    string  `json:"fixed_ip"`
	UseFixedIP bool    `json:"use_fixedip"`
	Hostname   string  `json:"hostname"`
	Name       string  `json:"name"`
	OUI        string  `json:"oui"`
	Network    string  `json:"network"`
	SwMAC      string  `json:"sw_mac"`
	SwPort     flexInt `json:"sw_port"`
	APMac      string  `json:"ap_mac"` // wireless clients: the AP they're associated with
	VLAN       flexInt `json:"vlan"`
	// Fingerprint: UniFi's own client identification. device_name is the
	// controller's name for what it matched (see fpdb.go); the numeric dev_id
	// names nothing without Ubiquiti's database, which Tessera does not ship.
	DeviceName string `json:"device_name"`
}

// deviceDTO is a subset of a UniFi device record (stat/device) — the UniFi gear
// itself (APs, switches, gateways).
type deviceDTO struct {
	MAC          string  `json:"mac"`
	IP           string  `json:"ip"`
	Name         string  `json:"name"`
	Model        string  `json:"model"`         // short code, e.g. "USPXG10P"
	ModelDisplay string  `json:"model_display"` // friendly name when the controller provides it, e.g. "USW Pro XG 10 PoE"
	Shortname    string  `json:"shortname"`     // the controller's short product code
	SysID        flexInt `json:"sysid"`         // the product's numeric system id
	Type         string  `json:"type"`          // usw | uap | ugw | udm | uxg ...
	// PortTable lists every physical port of port-bearing gear; its length is
	// the port count (measured: it always equals the highest port_idx).
	PortTable []struct {
		PortIdx flexInt `json:"port_idx"`
	} `json:"port_table"`
	Version string `json:"version"` // running firmware, e.g. "8.7.5"
	// Uplink: how this gear connects to its parent (→ the backbone topology).
	Uplink uplinkDTO `json:"uplink"`
}

// uplinkDTO is the parent link of a UniFi device (from stat/device.uplink).
type uplinkDTO struct {
	MAC        string  `json:"uplink_mac"`         // parent device MAC
	RemotePort flexInt `json:"uplink_remote_port"` // port on the parent
	Speed      flexInt `json:"speed"`              // negotiated link speed, Mbps
}

// settingSectionDTO is one section of rest/setting, holding the fields of the
// two sections that have carried the gateway's honeypot (2.0 E3). Every
// section has a key; the other fields are empty on sections that lack them.
//
// The older shape, measured on the QA controller (Network application 11.1.65
// on UniFi OS 6.1.7), read-only, structure only:
//
//	GET <prefix>/api/s/<site>/rest/setting
//	data[] where key == "ips":
//	  honeypot_enabled: bool
//	  honeypot[]: { ip_address: string (an address), network_id: string, version: "v4" }
//
// The newer shape, measured on the same controller after a Network
// application update on 2026-12-15: the "ips" section no longer carries
// honeypot or honeypot_enabled, and a "device_guard" section holds the decoy:
//
//	data[] where key == "device_guard":
//	  enabled: bool
//	  decoys[]: { ip_address: string, network_id: string, state: string, version: string }
//	  (also auto_release_hours, enabled_at, learning_until: number;
//	   network_ids: []string; network_mode, response: string)
//
// The one decoy measured there is the address the older shape declared as the
// honeypot. Its state field is not read: what its values mean is unmeasured,
// and every declared address is excluded whatever its state.
//
// network_id is the _id of a rest/networkconf object, and the address lies
// inside that network's ip_subnet. The honeypot address is not in stat/sta.
type settingSectionDTO struct {
	Key string `json:"key"`

	// The "ips" section (older shape).
	HoneypotEnabled *bool `json:"honeypot_enabled"`
	// A pointer so a missing or null key (unknown) is told apart from an
	// explicit empty list (no honeypots). Likewise Decoys.
	Honeypot *[]honeypotDTO `json:"honeypot"`

	// The "device_guard" section (newer shape).
	Enabled *bool          `json:"enabled"`
	Decoys  *[]honeypotDTO `json:"decoys"`

	// Malformed: the section's list was present but not a well-formed array
	// of addresses, so the whole response is no answer (decodeSettingSections).
	Malformed bool `json:"-"`
}

type honeypotDTO struct {
	IPAddress string `json:"ip_address"`
	NetworkID string `json:"network_id"`
	Version   string `json:"version"`
}

// networkDTO is a subset of a configured network (rest/networkconf).
type networkDTO struct {
	Name        string  `json:"name"`
	Purpose     string  `json:"purpose"`   // corporate | guest | wan | vlan-only
	IPSubnet    string  `json:"ip_subnet"` // gateway/cidr, e.g. "10.0.10.1/24"
	VLANEnabled bool    `json:"vlan_enabled"`
	VLAN        flexInt `json:"vlan"`
}
