// Package exclusion applies operator exclusions (2.0 E2): which addresses the
// active prober must never touch, which devices never alert or enter review,
// and which are hidden from lists and exports.
//
// One model covers what 1.x did with four partial mechanisms (scope edits, the
// Ignored flag, ad hoc rescan targets, and nothing at all for names). Security
// finding suppressions stay separate on purpose: accepting a risk on a device
// is a different decision from not looking at it.
package exclusion

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/breed007/Tessera/internal/entity"
)

// MaxReasonLen bounds the free-text reason. It is shown wherever the exclusion
// takes effect, so a paragraph is the most it should ever be.
const MaxReasonLen = 500

// Broad-prefix thresholds. A no-probe exclusion of a wide range is safe in the
// sense that it only ever sends less, but a typo there (a /8 for a /28) quietly
// turns discovery off, and a wide hidden range empties every list. The
// prober's own ceiling is a /16 sweep (maxTargets in the active package), so a
// prefix wider than that cannot be a range anyone is scanning. IPv6 is not
// swept in 2.0; /48 is the usual site allocation.
const (
	broadIPv4Bits = 16
	broadIPv6Bits = 48
)

// ParseTarget validates a raw target and returns its kind and normalized form:
// the canonical address, the masked prefix, a lower-case colon-separated MAC, or
// a lower-case FQDN without a trailing dot.
//
// A prefix with host bits set is refused rather than masked: "192.0.2.5/24"
// is more often a mistyped /32 than a deliberate /24, and guessing wrong
// either excludes too much or too little.
func ParseTarget(raw string) (entity.TargetKind, string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", "", errors.New("target is required")
	}
	if strings.Contains(t, "/") {
		p, err := netip.ParsePrefix(t)
		if err != nil {
			return "", "", fmt.Errorf("target %q is not a valid CIDR", t)
		}
		if p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return "", "", fmt.Errorf("target %q: write IPv4 ranges in dotted form, without a zone", t)
		}
		if m := p.Masked(); m != p {
			return "", "", fmt.Errorf("target %q has host bits set; use %s for the range or %s/%d for the address",
				t, m, p.Addr(), p.Addr().BitLen())
		}
		if p.Bits() == p.Addr().BitLen() {
			return entity.TargetIP, p.Addr().String(), nil // a /32 is an address
		}
		return entity.TargetCIDR, p.String(), nil
	}
	if a, err := netip.ParseAddr(t); err == nil {
		if a.Zone() != "" {
			return "", "", fmt.Errorf("target %q: zoned addresses are not supported", t)
		}
		return entity.TargetIP, a.Unmap().String(), nil
	}
	if looksLikeMAC(t) {
		hw, err := net.ParseMAC(t)
		if err != nil || len(hw) != 6 {
			return "", "", fmt.Errorf("target %q is not a valid 48-bit MAC address", t)
		}
		return entity.TargetMAC, hw.String(), nil
	}
	name := strings.ToLower(strings.TrimSuffix(t, "."))
	if err := validFQDN(name); err != nil {
		return "", "", fmt.Errorf("target %q is not an IP address, CIDR, MAC or host name: %v", t, err)
	}
	return entity.TargetFQDN, name, nil
}

// IsBroad reports whether a target is wide enough to need explicit
// confirmation.
func IsBroad(kind entity.TargetKind, target string) bool {
	if kind != entity.TargetCIDR {
		return false
	}
	p, err := netip.ParsePrefix(target)
	if err != nil {
		return false
	}
	if p.Addr().Is4() {
		return p.Bits() < broadIPv4Bits
	}
	return p.Bits() < broadIPv6Bits
}

// looksLikeMAC reports whether s is shaped like a MAC (separators : - or .),
// so a malformed MAC gets a MAC error rather than a host-name one.
func looksLikeMAC(s string) bool {
	if len(s) < 14 || len(s) > 17 {
		return false
	}
	seps := 0
	for _, c := range s {
		switch {
		case c == ':' || c == '-' || c == '.':
			seps++
		case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
		default:
			return false
		}
	}
	return seps >= 2
}

// validFQDN checks host-name syntax (RFC 1123 labels). A single label is
// allowed, since search domains resolve it, but an all-numeric name is not:
// it is a mistyped address, not a host.
func validFQDN(name string) error {
	if len(name) > 253 {
		return errors.New("longer than 253 characters")
	}
	letter := false
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return errors.New("each label must be 1 to 63 characters")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("a label cannot start or end with a hyphen")
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z':
				letter = true
			case (c >= '0' && c <= '9') || c == '-' || c == '_':
			default:
				return fmt.Errorf("character %q is not allowed", c)
			}
		}
	}
	if !letter {
		return errors.New("a host name needs at least one letter")
	}
	return nil
}

// ErrBroad is returned by NewOperator for a wide range that was not confirmed.
var ErrBroad = errors.New("target is a very wide range; resend with confirm_broad set to create it")

// NewOperator validates an operator's request and returns the exclusion to
// store. Expiry must be in the future; a wide CIDR needs confirmBroad.
func NewOperator(target string, reach entity.Reach, reason string, expires *time.Time, confirmBroad bool, by string, now time.Time) (entity.Exclusion, error) {
	kind, norm, err := ParseTarget(target)
	if err != nil {
		return entity.Exclusion{}, err
	}
	if !reach.Valid() {
		return entity.Exclusion{}, fmt.Errorf("reach must be one of no-probe, no-alert or hidden")
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > MaxReasonLen {
		return entity.Exclusion{}, fmt.Errorf("reason is longer than %d characters", MaxReasonLen)
	}
	if strings.ContainsAny(reason, "\x00\r\n") {
		return entity.Exclusion{}, errors.New("reason must be a single line of text")
	}
	if expires != nil {
		if !expires.After(now) {
			return entity.Exclusion{}, errors.New("expires_at must be in the future")
		}
		t := expires.UTC()
		expires = &t
	}
	if IsBroad(kind, norm) && !confirmBroad {
		return entity.Exclusion{}, ErrBroad
	}
	return entity.Exclusion{
		Target: norm, Kind: kind, Reach: reach, Reason: reason, Origin: entity.OriginOperator,
		CreatedAt: now.UTC(), CreatedBy: by, ExpiresAt: expires,
	}, nil
}
