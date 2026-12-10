package observation

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// Device identifiers (2.0 E4).
//
// When no MAC is available (a routed VLAN, which is every VLAN but the
// sensor's own), a host is keyed on an identifier the device publishes about
// itself. Each is carried as a device_id observation on an IP subject, and the
// value IS the identity key the reconciler would give the host, namespace
// included, so the log, the entity layer and the API all spell an identifier
// the same way.
//
// The kinds are listed strongest first. The order is the precedence the
// reconciler uses when one device presents several of them.
//
//	udn:   UPnP device UDN (UPnP Device Architecture 1.1: "uuid:" + an RFC 4122
//	       UUID, the same value in the SSDP USN header and the description's
//	       <UDN>). Fixed by the device, not by the network.
//	hap:   HomeKit Accessory Protocol Device ID, the "id" key of a _hap._tcp
//	       DNS-SD TXT record (HomeKit Accessory Protocol Specification,
//	       non-commercial version). MAC-shaped, but the specification defines
//	       it as a random value chosen at factory reset, so it is NOT a MAC and
//	       must never be keyed as one.
//	sshfp: SHA-256 fingerprint of an SSH server host key (RFC 4253 key
//	       exchange, RFC 4251 key encoding), written exactly as ssh-keygen -l
//	       prints it ("SHA256:" + unpadded base64).
//	tlsfp: SHA-256 of the DER encoding of a self-signed TLS leaf certificate
//	       (X.509, RFC 5280), lowercase hex.
//
// UDN and HAP ids are high-confidence: a device carries one for its lifetime
// (or until a factory reset). Host keys and self-signed certificates are
// medium: they are per installation and are copied whenever a VM or a disk
// image is cloned, which is why a value seen on two devices at once identifies
// nothing (see the reconciler's identity resolution).
const (
	IDKindUDN = "udn"
	IDKindHAP = "hap"
	IDKindSSH = "sshfp"
	IDKindTLS = "tlsfp"
)

// idKinds is the precedence order, strongest first.
var idKinds = []string{IDKindUDN, IDKindHAP, IDKindSSH, IDKindTLS}

// Confidence a collector attaches to each kind of device_id. It states how sure
// the collector is that the device presented this value, which is the same for
// every kind; what differs is how much the value says about identity, and that
// is the kind's tier, not this number.
const (
	ConfDeviceIDHigh   = 90
	ConfDeviceIDMedium = 70
)

// DeviceIDRank returns the precedence of an identifier's kind (0 is strongest)
// and whether the identifier is of a known kind.
func DeviceIDRank(id string) (int, bool) {
	kind, _, ok := strings.Cut(id, ":")
	if !ok {
		return 0, false
	}
	for i, k := range idKinds {
		if k == kind {
			return i, true
		}
	}
	return 0, false
}

// DeviceIDHigh reports whether an identifier is of a high-confidence kind.
func DeviceIDHigh(id string) bool {
	r, ok := DeviceIDRank(id)
	return ok && r <= 1
}

// IsDeviceIDKey reports whether a host stable id is a device identifier (as
// opposed to "mac:" or "ip:").
func IsDeviceIDKey(id string) bool {
	_, err := NormalizeDeviceID(id)
	return err == nil
}

// DeviceIDLabel is how a report names the kind of an identifier.
func DeviceIDLabel(id string) string {
	kind, _, _ := strings.Cut(id, ":")
	switch kind {
	case IDKindUDN:
		return "UPnP device UDN"
	case IDKindHAP:
		return "HomeKit device id"
	case IDKindSSH:
		return "SSH host key"
	case IDKindTLS:
		return "self-signed TLS certificate"
	}
	return ""
}

// NormalizeDeviceID validates a device identifier and returns its canonical
// form. Everything here comes off the wire from a device, so the grammar is
// strict: a value that does not fit is refused rather than repaired, and a
// refused identifier is a gap, never a wrong key.
func NormalizeDeviceID(id string) (string, error) {
	kind, v, ok := strings.Cut(id, ":")
	if !ok {
		return "", fmt.Errorf("device id %q: no kind", id)
	}
	switch kind {
	case IDKindUDN:
		if u, ok := normalizeUUID(v); ok {
			return IDKindUDN + ":" + u, nil
		}
	case IDKindHAP:
		if h, ok := normalizeHAPID(v); ok {
			return IDKindHAP + ":" + h, nil
		}
	case IDKindSSH:
		if b, ok := strings.CutPrefix(v, "SHA256:"); ok && len(b) == 43 {
			if raw, err := base64.RawStdEncoding.DecodeString(b); err == nil && len(raw) == sha256.Size {
				return id, nil
			}
		}
	case IDKindTLS:
		if len(v) == 2*sha256.Size {
			if _, err := hex.DecodeString(v); err == nil {
				return IDKindTLS + ":" + strings.ToLower(v), nil
			}
		}
	}
	return "", fmt.Errorf("device id %q: malformed", id)
}

// UDNID builds a udn: identifier from a UPnP UDN ("uuid:…") or a USN's
// leading "uuid:…" part.
func UDNID(udn string) (string, bool) {
	v, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(udn)), "uuid:")
	if !ok {
		return "", false
	}
	u, ok := normalizeUUID(v)
	if !ok {
		return "", false
	}
	return IDKindUDN + ":" + u, true
}

// HAPID builds a hap: identifier from a _hap._tcp TXT "id" value.
func HAPID(v string) (string, bool) {
	h, ok := normalizeHAPID(v)
	if !ok {
		return "", false
	}
	return IDKindHAP + ":" + h, true
}

// SSHFingerprintID builds an sshfp: identifier from the wire encoding of an SSH
// public key (RFC 4253 §6.6), the same bytes ssh-keygen hashes.
func SSHFingerprintID(wireKey []byte) string {
	sum := sha256.Sum256(wireKey)
	return IDKindSSH + ":SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// TLSFingerprintID builds a tlsfp: identifier from a certificate's DER bytes,
// the same bytes openssl x509 -fingerprint -sha256 hashes.
func TLSFingerprintID(der []byte) string {
	sum := sha256.Sum256(der)
	return IDKindTLS + ":" + hex.EncodeToString(sum[:])
}

// normalizeUUID accepts the RFC 4122 textual form (8-4-4-4-12 hex digits) in
// either case and returns it in lowercase. UPnP Device Architecture 1.1
// requires this form; a device that publishes something else gets no udn: key.
// A placeholder (see placeholder) is refused too.
func normalizeUUID(v string) (string, bool) {
	v = strings.ToLower(v)
	if len(v) != 36 {
		return "", false
	}
	for i, c := range v {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return "", false
			}
		default:
			if !isHex(c) {
				return "", false
			}
		}
	}
	if placeholder(v) {
		return "", false
	}
	return v, true
}

// placeholder reports whether every hex digit of v is the same, as in the nil
// UUID (RFC 4122 §4.1.7), all ones, or an all-zero id. Firmware that ships
// such a value gives every unit the same one, so it names no device.
func placeholder(v string) bool {
	var first rune
	for _, c := range v {
		if !isHex(c) {
			continue
		}
		if first == 0 {
			first = c
		} else if c != first {
			return false
		}
	}
	return true
}

// normalizeHAPID accepts the HAP Device ID format, six colon-separated pairs
// of hex digits, and returns it in lowercase.
func normalizeHAPID(v string) (string, bool) {
	v = strings.ToLower(strings.TrimSpace(v))
	if len(v) != 17 {
		return "", false
	}
	for i, c := range v {
		if i%3 == 2 {
			if c != ':' {
				return "", false
			}
		} else if !isHex(c) {
			return "", false
		}
	}
	if placeholder(v) {
		return "", false
	}
	return v, true
}

func isHex(c rune) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}
