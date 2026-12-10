package active

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// TestSNMP verifies an SNMP community against a device (§M10 settings test) by
// reading sysName. A nil error with a name means the community works. guard
// (may be nil) refuses an excluded device: an operator's test button is still a
// packet on the wire.
func TestSNMP(ctx context.Context, guard Guard, ip, community string) (string, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", errors.New("enter a device IP to test against")
	}
	if guard != nil && guard.Blocked(a.Unmap()) {
		return "", errors.New("that address is excluded from probing")
	}
	if community == "" {
		return "", errors.New("community string is empty")
	}
	name, err := snmpGet(ctx, newSender(guard), ip, community, oidSysName, 4*time.Second)
	if err != nil {
		return "", err
	}
	if name == "" {
		return "", errors.New("no response (wrong community, SNMP disabled, or unreachable)")
	}
	return name, nil
}
