// Package observation defines the append-only observation log — the one shape
// every collector writes in (§3.1). Nothing in the system talks to the entity
// tables directly; collectors emit Observations and the reconciler folds them.
package observation

import (
	"encoding/json"
	"fmt"
	"time"
)

// Source identifies the kind of signal that produced an observation (§3.1).
type Source string

const (
	SourcePassiveARP      Source = "passive_arp"
	SourcePassiveDHCP     Source = "passive_dhcp"
	SourcePassiveDHCP6    Source = "passive_dhcp6"
	SourcePassiveMDNS     Source = "passive_mdns"
	SourcePassiveSSDP     Source = "passive_ssdp"
	SourcePassiveNBNS     Source = "passive_netbios"
	SourcePassiveTLS      Source = "passive_tls_sni"
	SourceActiveICMP      Source = "active_icmp"
	SourceActiveARP       Source = "active_arp"
	SourceActiveTCP       Source = "active_tcp"
	SourceActiveUDP       Source = "active_udp"          // UDP service probe
	SourceActiveTCPBeh    Source = "active_tcp_behavior" // TCP behavioral fingerprint
	SourceActiveRDNS      Source = "active_rdns"
	SourceActiveSNMP      Source = "active_snmp"
	SourceActiveMDNS      Source = "active_mdns"        // unicast mDNS query (service types, model=)
	SourceActiveMedia     Source = "active_media"       // AirPlay/Cast HTTP identity probe
	SourceActiveNTLM      Source = "active_ntlm"        // NTLMSSP challenge on SMB/RDP (Windows build + names)
	SourceActiveProxmoxVE Source = "active_proxmox_ve"  // unauthenticated Proxmox VE login page (identity + version)
	SourceActiveESPHome   Source = "active_esphome"     // ESPHome /events stream (title + entity set)
	SourceActiveSSDP      Source = "active_ssdp"        // unicast SSDP M-SEARCH (UPnP device UDN)
	SourceActiveSSH       Source = "active_ssh_hostkey" // SSH key exchange up to the server's host key
	SourceActiveTLS       Source = "active_tls_cert"    // TLS handshake up to the server's leaf certificate
	SourceInferred        Source = "inferred"           // reconciler's generic-inference layer
	SourceReconcile       Source = "reconcile"          // a conclusion the reconciler keeps after compaction removes its evidence
	SourceUniFi           Source = "unifi"
	SourceProxmox         Source = "proxmox" // Proxmox VE VM/CT inventory
	SourceFingerbank      Source = "fingerbank"
	SourceDHCPLeases      Source = "dhcp_leases" // gateway/server DHCP lease table (dnsmasq, …)
	SourceDNS             Source = "dns"         // authoritative name↔IP records (hosts files, AdGuard)
	SourceManual          Source = "manual"
)

var validSources = map[Source]bool{
	SourcePassiveARP: true, SourcePassiveDHCP: true, SourcePassiveDHCP6: true,
	SourcePassiveMDNS: true, SourcePassiveSSDP: true, SourcePassiveNBNS: true,
	SourcePassiveTLS: true, SourceActiveICMP: true, SourceActiveARP: true,
	SourceActiveTCP: true, SourceActiveUDP: true, SourceActiveTCPBeh: true, SourceActiveRDNS: true,
	SourceActiveSNMP: true, SourceActiveMDNS: true, SourceActiveMedia: true, SourceActiveNTLM: true, SourceActiveProxmoxVE: true, SourceActiveESPHome: true, SourceInferred: true,
	SourceActiveSSDP: true, SourceActiveSSH: true, SourceActiveTLS: true, SourceReconcile: true,
	SourceUniFi: true, SourceProxmox: true, SourceFingerbank: true, SourceDHCPLeases: true, SourceDNS: true, SourceManual: true,
}

// SubjectType is what the subject identifier refers to (§3.1).
type SubjectType string

const (
	SubjectMAC  SubjectType = "mac"
	SubjectIPv4 SubjectType = "ipv4"
	SubjectIPv6 SubjectType = "ipv6"
	SubjectHost SubjectType = "host"
)

var validSubjectTypes = map[SubjectType]bool{
	SubjectMAC: true, SubjectIPv4: true, SubjectIPv6: true, SubjectHost: true,
}

// Attribute is the fact being asserted about the subject (§3.1). The enum is
// extensible; this is the starting set.
type Attribute string

const (
	AttrIPBinding       Attribute = "ip_binding"
	AttrLiveness        Attribute = "liveness"
	AttrHostname        Attribute = "hostname"
	AttrOUIVendor       Attribute = "oui_vendor"
	AttrDHCPFingerprint Attribute = "dhcp_fingerprint"
	AttrDHCPVendor      Attribute = "dhcp_vendor"
	AttrUserAgent       Attribute = "user_agent"
	AttrDeviceClass     Attribute = "device_class"
	AttrOSGuess         Attribute = "os_guess"
	// AttrOSVersion is the OS release, held SEPARATELY from os_guess so each is
	// contested on its own evidence. The two frequently come from different
	// sources at different strengths — an mDNS service type says "macOS" while
	// only an AirPlay /info read says "26.6" — and folding them into one string
	// meant the weaker, more numerous bare guesses kept beating the versioned
	// ones. Values are BARE ("26.6", "13", "11 24H2 (build 26100)"); the caller
	// composes "os_guess + os_version" for display.
	AttrOSVersion     Attribute = "os_version"
	AttrFirmware      Attribute = "firmware" // device firmware/version (e.g. UniFi gear)
	AttrModel         Attribute = "model"    // precise hardware model (mDNS self-report > UniFi)
	AttrOpenPort      Attribute = "open_port"
	AttrServiceBanner Attribute = "service_banner"
	// AttrSilentService: a banner grab ran on an open port where a real service
	// must answer (SSH speaks first; HTTP answers the HEAD Tessera sends) and
	// got zero bytes. Positive evidence of silence, distinct from "no banner
	// recorded", which also covers banners turned off. Value "tcp/<port>".
	AttrSilentService  Attribute = "silent_service"
	AttrTCPBehavior    Attribute = "tcp_behavior" // closed-port behavior: rst_immediate|silent_drop|icmp_unreachable
	AttrSwitchPort     Attribute = "switch_port"
	AttrVLANMembership Attribute = "vlan_membership"
	AttrSubnetHint     Attribute = "subnet_hint"
	AttrFirstSeen      Attribute = "first_seen"
	AttrLastSeen       Attribute = "last_seen"
	// Human-annotation attributes (§3.2). Written only by the manual source via
	// the API; authoritative in reconciliation.
	AttrIsExpected  Attribute = "is_expected"  // "true"/"false" — device is known/expected
	AttrIgnored     Attribute = "ignored"      // 1.x review flag; inert since 2.0 (migrated to a no-alert exclusion)
	AttrTags        Attribute = "tags"         // comma-joined operator tags
	AttrNotes       Attribute = "notes"        // free-text operator note
	AttrReservation Attribute = "reservation"  // on an IP: "reserved"
	AttrDisplayName Attribute = "display_name" // operator-set host name
	AttrIcon        Attribute = "icon"         // operator-set device icon id (§M12)
	AttrDHCPLease   Attribute = "dhcp_lease"   // on an IP: "reserved" (static mapping) | "dynamic", from the DHCP server

	// AttrDeviceID is an identifier the device published about itself (2.0
	// E4), on an IP subject. The value is a full identity key ("udn:…",
	// "sshfp:…"); see deviceid.go.
	AttrDeviceID Attribute = "device_id"
	// AttrDeviceIDShared marks an identifier the reconciler found on two
	// devices, on a host subject naming it, with the value "true". The
	// sightings that proved it do not survive log compaction; the mark does,
	// so a shared identifier stays shared.
	AttrDeviceIDShared Attribute = "device_id_shared"
)

var validAttributes = map[Attribute]bool{
	AttrIPBinding: true, AttrLiveness: true, AttrHostname: true, AttrOUIVendor: true,
	AttrDHCPFingerprint: true, AttrDHCPVendor: true, AttrUserAgent: true,
	AttrDeviceClass: true, AttrOSGuess: true, AttrOSVersion: true, AttrFirmware: true, AttrModel: true, AttrOpenPort: true, AttrServiceBanner: true,
	AttrTCPBehavior: true, AttrSilentService: true,
	AttrSwitchPort: true, AttrVLANMembership: true, AttrSubnetHint: true,
	AttrFirstSeen: true, AttrLastSeen: true,
	AttrIsExpected: true, AttrIgnored: true, AttrTags: true, AttrNotes: true, AttrReservation: true, AttrDisplayName: true, AttrIcon: true,
	AttrDHCPLease: true, AttrDeviceID: true, AttrDeviceIDShared: true,
}

// IsValidAttribute reports whether attr is a known observation attribute.
func IsValidAttribute(attr Attribute) bool { return validAttributes[attr] }

// Observation is one raw, immutable assertion in the append-only log. Every
// collector — passive, active, UniFi, Fingerbank, manual — produces exactly
// this shape. ID is assigned by the store on Append.
type Observation struct {
	ID          int64           `json:"id"`
	ObservedAt  time.Time       `json:"observed_at"`   // when the signal was seen (not when written)
	Source      Source          `json:"source"`        //
	CollectorID string          `json:"collector_id"`  // which sensor/poller instance produced it
	SubjectType SubjectType     `json:"subject_type"`  //
	Subject     string          `json:"subject"`       // normalized MAC / IP / host key
	Attribute   Attribute       `json:"attribute"`     //
	Value       string          `json:"value"`         // asserted value (text or JSON)
	Confidence  int             `json:"confidence"`    // 0–100, the collector's confidence in THIS assertion
	Raw         json.RawMessage `json:"raw,omitempty"` // optional original payload for audit/debug
}

// Validate checks enum membership and bounds. The store rejects observations
// that fail this so the log never holds malformed rows.
func (o Observation) Validate() error {
	if o.ObservedAt.IsZero() {
		return fmt.Errorf("observation: observed_at is zero")
	}
	if !validSources[o.Source] {
		return fmt.Errorf("observation: invalid source %q", o.Source)
	}
	if o.CollectorID == "" {
		return fmt.Errorf("observation: empty collector_id")
	}
	if !validSubjectTypes[o.SubjectType] {
		return fmt.Errorf("observation: invalid subject_type %q", o.SubjectType)
	}
	if o.Subject == "" {
		return fmt.Errorf("observation: empty subject")
	}
	if !validAttributes[o.Attribute] {
		return fmt.Errorf("observation: invalid attribute %q", o.Attribute)
	}
	if o.Confidence < 0 || o.Confidence > 100 {
		return fmt.Errorf("observation: confidence %d out of range 0-100", o.Confidence)
	}
	// A device identifier becomes an identity key, so a malformed one never
	// enters the log; and a host subject must be an identity key the
	// reconciler can resolve, or the observation would attach to nothing.
	if o.Attribute == AttrDeviceID {
		if o.SubjectType != SubjectIPv4 && o.SubjectType != SubjectIPv6 {
			return fmt.Errorf("observation: device_id needs an IP subject")
		}
		if _, err := NormalizeDeviceID(o.Value); err != nil {
			return fmt.Errorf("observation: %w", err)
		}
	}
	if o.Attribute == AttrDeviceIDShared && (o.SubjectType != SubjectHost || o.Source != SourceReconcile || o.Value != "true") {
		return fmt.Errorf("observation: device_id_shared is recorded only by the reconciler, on a host subject, as \"true\"")
	}
	if o.SubjectType == SubjectHost {
		if _, err := NormalizeDeviceID(o.Subject); err != nil {
			return fmt.Errorf("observation: host subject: %w", err)
		}
	}
	return nil
}
