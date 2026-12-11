package settings

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Scan-range limits (2.0 U7). The prober sweeps at most MaxSweepAddresses
// addresses across every range, so a range wider than a /16 is skipped
// whole; refusing it when it is added says so while the operator is looking.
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

// rangeOf reads one scan range: an IPv4 or IPv6 prefix, or an IPv4 address
// alone (a range of one). Host bits are masked: "192.0.2.5/24" is saved as
// 192.0.2.0/24.
func rangeOf(raw string) (netip.Prefix, bool) {
	t := strings.TrimSpace(raw)
	if !strings.Contains(t, "/") {
		if a, err := netip.ParseAddr(t); err == nil && a.Is4() {
			return netip.PrefixFrom(a, 32), true
		}
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(t)
	if err != nil {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// scanProblem says why the sweep cannot use a range that parses, or returns
// "" when it can. refused words it for a new range, which is not saved;
// otherwise it is worded for a saved one, which is kept and skipped.
func scanProblem(p netip.Prefix, refused bool) string {
	switch {
	case !p.Addr().Is4() && refused:
		return fmt.Sprintf("%s is an IPv6 range, and Tessera sweeps IPv4 only. Enter an IPv4 range instead", p)
	case !p.Addr().Is4():
		return fmt.Sprintf("%s is an IPv6 range; Tessera sweeps IPv4 only, so it is skipped. Remove it", p)
	case p.Bits() < WidestScanBits && refused:
		return fmt.Sprintf("%s is wider than a /%d, the most Tessera sweeps. Split it into /%d ranges or narrower", p, WidestScanBits, WidestScanBits)
	case p.Bits() < WidestScanBits:
		return fmt.Sprintf("%s is wider than a /%d, the most Tessera sweeps, so it is skipped. Split it into /%d ranges or narrower", p, WidestScanBits, WidestScanBits)
	}
	return ""
}

func addresses(ps []netip.Prefix) int {
	n := 0
	for _, p := range ps {
		if p.Addr().Is4() && p.Bits() >= WidestScanBits {
			n += 1 << (32 - p.Bits())
		}
	}
	return n
}

// CheckScan checks the scan fields of next against cur, the settings in
// effect, and returns next with its ranges in canonical form plus warnings
// about values it keeps that the sweep cannot use.
//
// Only what changed is held to the rules. A range, an interval or an empty
// list that was already in effect is kept and reported as a warning, so a
// value saved before a rule existed (or set in the configuration file) never
// stops an administrator saving something else. A new range that cannot be
// swept is refused; a new range wider than a /22 needs confirmBroad.
func CheckScan(next, cur Editable, confirmBroad bool) (Editable, []string, error) {
	had := map[string]bool{}
	var curRanges []netip.Prefix
	for _, raw := range cur.ActiveProbeSubnets {
		if p, ok := rangeOf(raw); ok {
			had[p.String()] = true
			curRanges = append(curRanges, p)
		} else {
			had[strings.TrimSpace(raw)] = true
		}
	}
	var warnings []string
	var broad []string
	var kept []netip.Prefix
	out := make([]string, 0, len(next.ActiveProbeSubnets))
	seen := map[string]bool{}
	added := false
	for _, raw := range next.ActiveProbeSubnets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		p, ok := rangeOf(t)
		if !ok {
			if had[t] {
				out = append(out, t)
				warnings = append(warnings, fmt.Sprintf("%q is not a range, so it is skipped. Write it as an address and prefix length, such as 192.0.2.0/24, or remove it", t))
				continue
			}
			return next, nil, fmt.Errorf("%w: %q is not a range; write it as an address and prefix length, such as 192.0.2.0/24", ErrInvalid, t)
		}
		key := p.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		if problem := scanProblem(p, false); problem != "" {
			if !had[key] {
				return next, nil, fmt.Errorf("%w: %s", ErrInvalid, scanProblem(p, true))
			}
			warnings = append(warnings, problem+".")
		} else if !had[key] {
			added = true
			if p.Bits() < BroadScanBits {
				broad = append(broad, key)
			}
		}
		kept = append(kept, p)
		out = append(out, key)
	}
	if total := addresses(kept); total > MaxSweepAddresses {
		msg := fmt.Sprintf("the ranges add up to %d addresses; Tessera sweeps at most %d, so remove or narrow some", total, MaxSweepAddresses)
		if added || total > addresses(curRanges) {
			return next, nil, fmt.Errorf("%w: %s", ErrInvalid, msg)
		}
		warnings = append(warnings, strings.ToUpper(msg[:1])+msg[1:]+". Ranges past the limit are skipped.")
	}
	if len(broad) > 0 && !confirmBroad {
		verb, it := "covers", "it"
		if len(broad) > 1 {
			verb, it = "cover", "them"
		}
		return next, nil, fmt.Errorf("%w: %s %s more addresses than most networks have; resend with confirm_broad set to scan %s",
			ErrBroad, strings.Join(broad, ", "), verb, it)
	}
	next.ActiveProbeSubnets = out

	if next.ActiveProbeEnabled && len(out) == 0 {
		if !(cur.ActiveProbeEnabled && len(cur.ActiveProbeSubnets) == 0) {
			return next, nil, fmt.Errorf("%w: add at least one range to scan, or turn scanning off", ErrInvalid)
		}
		warnings = append(warnings, "Scanning is on with no ranges, so nothing is swept. Add a range or turn scanning off.")
	}
	if m := next.ActiveProbeIntervalMinutes; m != 0 && (m < MinSweepMinutes || m > MaxSweepMinutes) {
		if m != cur.ActiveProbeIntervalMinutes {
			return next, nil, fmt.Errorf("%w: the sweep interval must be between %d and %d minutes", ErrInvalid, MinSweepMinutes, MaxSweepMinutes)
		}
		warnings = append(warnings, fmt.Sprintf("The sweep runs every %d minutes, outside the %d to %d minutes Settings offers. Choose another interval to change it.", m, MinSweepMinutes, MaxSweepMinutes))
	}
	return next, warnings, nil
}

// ScanWarnings is what CheckScan would warn about in the settings in effect,
// for showing beside them before anything is saved.
func ScanWarnings(cur Editable) []string {
	_, w, err := CheckScan(cur, cur, true)
	if err != nil {
		return []string{err.Error()}
	}
	return w
}
