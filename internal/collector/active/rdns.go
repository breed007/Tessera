package active

import (
	"context"
	"strings"
)

// reverseDNS resolves the PTR record for ip and returns the first name (trailing
// dot stripped). It uses the system resolver through the sender, which skips
// excluded addresses; failures yield "".
func reverseDNS(ctx context.Context, s *sender, ip string) string {
	names, err := s.lookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(strings.TrimSpace(names[0]), ".")
}
