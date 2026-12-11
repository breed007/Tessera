package settings

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Scan-range limits (2.0 U7). The prober sweeps at most MaxSweepAddresses
// addresses across every range, so a range wider than a /16 is skipped
// whole; refusing it when it is saved says so while the operator is looking.
// A range wider than BroadScanBits is legal but is many more addresses than
// a home or small-office network has, so adding one takes a second yes, as
// a wide exclusion does.
const (
	MaxSweepAddresses = 65536
	WidestScanBits    = 16
	BroadScanBits     = 22
)

// ErrBroad marks a scan range that needs confirm_broad. Its message names
// the field so a client can tell it from any other refusal.
var ErrBroad = errors.New("confirm_broad")

// CheckScanScope validates the ranges the sweep will probe and returns them
// trimmed and in canonical form. previous is the list in effect now: a wide
// range already in it was confirmed when it was added and is not asked about
// again.
//
// A range with host bits set is refused rather than masked, as an exclusion
// target is: "192.0.2.5/24" is more often a mistyped address than a range.
func CheckScanScope(subnets, previous []string, confirmBroad bool) ([]string, error) {
	had := map[string]bool{}
	for _, p := range previous {
		if pp, err := netip.ParsePrefix(strings.TrimSpace(p)); err == nil {
			had[pp.Masked().String()] = true
		}
	}
	out := make([]string, 0, len(subnets))
	seen := map[string]bool{}
	total := 0
	var broad []string
	for _, raw := range subnets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if !strings.Contains(t, "/") {
			if a, err := netip.ParseAddr(t); err == nil && a.Is4() {
				t += "/32" // one address is a range of one
			}
		}
		p, err := netip.ParsePrefix(t)
		if err != nil {
			return nil, fmt.Errorf("%w: %q is not a range; write it as an address and prefix length, such as 192.0.2.0/24", ErrInvalid, raw)
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("%w: %q is not an IPv4 range; Tessera sweeps IPv4 only", ErrInvalid, raw)
		}
		if m := p.Masked(); m != p {
			return nil, fmt.Errorf("%w: %q has host bits set; use %s for the range or %s/32 for the address", ErrInvalid, raw, m, p.Addr())
		}
		if p.Bits() < WidestScanBits {
			return nil, fmt.Errorf("%w: %s is wider than a /%d, the most Tessera sweeps; split it into /%d ranges or narrower", ErrInvalid, p, WidestScanBits, WidestScanBits)
		}
		key := p.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		total += 1 << (32 - p.Bits())
		if p.Bits() < BroadScanBits && !had[key] {
			broad = append(broad, key)
		}
		out = append(out, key)
	}
	if total > MaxSweepAddresses {
		return nil, fmt.Errorf("%w: the ranges add up to %d addresses; Tessera sweeps at most %d, so remove or narrow some", ErrInvalid, total, MaxSweepAddresses)
	}
	if len(broad) > 0 && !confirmBroad {
		verb, it := "covers", "it"
		if len(broad) > 1 {
			verb, it = "cover", "them"
		}
		return nil, fmt.Errorf("%w: %s %s more addresses than most networks have; resend with confirm_broad set to scan %s",
			ErrBroad, strings.Join(broad, ", "), verb, it)
	}
	return out, nil
}
