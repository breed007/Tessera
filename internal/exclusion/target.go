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
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/breed007/Tessera/internal/entity"
)

// MaxReasonLen bounds the free-text reason. It is shown wherever the exclusion
// takes effect, so a paragraph is the most it should ever be.
const MaxReasonLen = 500

// MaxExpiryDays bounds an expiry. Anything further out is "never" in
// practice, and an unbounded value overflowed the stored timestamp, which
// then never expired at all.
const MaxExpiryDays = 3650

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
	// MAC forms go first: a bare 12-digit hex string is a MAC, never a host
	// name, and six short colon groups are a MAC that IPv6 parsing would
	// reject with a less useful error. parseMAC leaves every other colon
	// form to the IPv6 parser, and a dotted form to the host-name check
	// unless all three groups are hex.
	if hw, ok, err := parseMAC(t); ok {
		if err != nil {
			return "", "", err
		}
		return entity.TargetMAC, hw, nil
	}
	if a, err := netip.ParseAddr(t); err == nil {
		if a.Zone() != "" {
			return "", "", fmt.Errorf("target %q: zoned addresses are not supported", t)
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsLoopback() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return "", "", fmt.Errorf("target %q is not a device address", t)
		}
		return entity.TargetIP, a.String(), nil
	}
	if strings.Contains(t, ":") {
		return "", "", fmt.Errorf("target %q is not a valid IPv6 address or MAC address (a MAC has six groups of two hex digits)", t)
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

// parseMAC recognizes the MAC spellings an operator is likely to paste:
// six colon- or hyphen-separated octets, three dotted groups of four, or 12
// bare hex digits. ok reports that t is shaped like a hardware address at all,
// so a malformed MAC gets a MAC error rather than a host-name one. All-zero and
// broadcast MACs identify no device and are refused.
func parseMAC(t string) (mac string, ok bool, err error) {
	isHex := func(s string) bool {
		for _, c := range s {
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return s != ""
	}
	var hexDigits string
	switch {
	case len(t) == 12 && isHex(t):
		hexDigits = t
	case strings.Count(t, ".") == 2 && len(t) == 14 && t[4] == '.' && t[9] == '.':
		g := strings.Split(t, ".")
		hexDigits = g[0] + g[1] + g[2]
		if !isHex(hexDigits) || !strings.ContainsAny(g[2], "0123456789") {
			// A host name that happens to have this shape: cafe.babe.home,
			// or dead.beef.cafe, all hex but under a real top-level domain.
			// No top-level domain contains a digit, so a dotted MAC must
			// have one in its last group; one without (rare: 1 in 26 MACs)
			// is written with colons instead.
			return "", false, nil
		}
	default:
		sep := ":"
		if strings.Contains(t, "-") {
			sep = "-"
		}
		g := strings.Split(t, sep)
		if len(g) < 6 {
			return "", false, nil
		}
		// With colons, only exactly six groups of one or two hex digits are a
		// MAC. Anything else is read as an IPv6 address, including eight
		// short groups ("1:2:3:4:5:6:7:8"), which is a valid IPv6 address in
		// full form; the IPv6 parser then accepts it or gives the error.
		if sep == ":" && len(g) != 6 {
			// Except eight groups of exactly two hex digits: that is how an
			// 8-byte (EUI-64) hardware address is written, and reading it as
			// IPv6 would exclude an address nobody meant.
			if len(g) == 8 && !slices.ContainsFunc(g, func(x string) bool { return len(x) != 2 || !isHex(x) }) {
				return "", true, fmt.Errorf("target %q looks like an 8-byte hardware address; Tessera matches 6-byte MACs (for an IPv6 address, write it in compressed form)", t)
			}
			return "", false, nil
		}
		short := true
		for _, x := range g {
			if len(x) > 2 || !isHex(x) {
				short = false
			}
		}
		if !short {
			if sep == "-" {
				return "", true, fmt.Errorf("target %q is not a valid MAC address", t)
			}
			return "", false, nil // an IPv6 address
		}
		if len(g) != 6 {
			return "", true, fmt.Errorf("target %q has %d groups; a MAC address has six", t, len(g))
		}
		for _, x := range g {
			hexDigits += strings.Repeat("0", 2-len(x)) + x
		}
	}
	hexDigits = strings.ToLower(hexDigits)
	if hexDigits == "000000000000" || hexDigits == "ffffffffffff" {
		return "", true, fmt.Errorf("target %q is the all-zero or broadcast MAC, which identifies no device", t)
	}
	parts := make([]string, 6)
	for i := range parts {
		parts[i] = hexDigits[2*i : 2*i+2]
	}
	return strings.Join(parts, ":"), true, nil
}

// validFQDN checks host-name syntax (RFC 1123 labels). It must be fully
// qualified: a single label depends on the resolver's search list, which can
// change under it. The last label must contain a letter, so a mistyped address
// is never taken for a name, and localhost is refused.
func validFQDN(name string) error {
	if len(name) > 253 {
		return errors.New("longer than 253 characters")
	}
	if !strings.Contains(name, ".") {
		return errors.New("a host name must be fully qualified (contain a dot)")
	}
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return errors.New("localhost is not a device")
	}
	labels := strings.Split(name, ".")
	if !strings.ContainsFunc(labels[len(labels)-1], func(c rune) bool { return c >= 'a' && c <= 'z' }) {
		return errors.New("the last label needs a letter")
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

// CleanReason trims an operator's reason and checks it is one line of plain
// text no longer than MaxReasonLen.
func CleanReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	if len(reason) > MaxReasonLen {
		return "", fmt.Errorf("reason is longer than %d characters", MaxReasonLen)
	}
	// Control characters break the line; format characters (bidi overrides,
	// zero-width joiners) make the reason display differently from what it
	// says, which is the last thing a reason shown in the UI should do.
	if strings.ContainsFunc(reason, func(r rune) bool { return unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) }) {
		return "", errors.New("reason must be a single line of plain text (no control, bidi or zero-width characters)")
	}
	return reason, nil
}

// CheckExpiry checks an operator's expiry: in the future and no more than
// MaxExpiryDays away. It returns the expiry in UTC; nil stays nil (never).
func CheckExpiry(expires *time.Time, now time.Time) (*time.Time, error) {
	if expires == nil {
		return nil, nil
	}
	if !expires.After(now) {
		return nil, errors.New("expires_at must be in the future")
	}
	if expires.After(now.AddDate(0, 0, MaxExpiryDays)) {
		return nil, fmt.Errorf("expiry is more than %d days away; leave it empty for an exclusion that never expires", MaxExpiryDays)
	}
	t := expires.UTC()
	return &t, nil
}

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
	reason, err = CleanReason(reason)
	if err != nil {
		return entity.Exclusion{}, err
	}
	expires, err = CheckExpiry(expires, now)
	if err != nil {
		return entity.Exclusion{}, err
	}
	if IsBroad(kind, norm) && !confirmBroad {
		return entity.Exclusion{}, ErrBroad
	}
	return entity.Exclusion{
		Target: norm, Kind: kind, Reach: reach, Reason: reason, Origin: entity.OriginOperator,
		CreatedAt: now.UTC(), CreatedBy: by, ExpiresAt: expires,
	}, nil
}
