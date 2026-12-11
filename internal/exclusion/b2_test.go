package exclusion

import (
	"testing"

	"github.com/breed007/Tessera/internal/entity"
)

// Eight one-digit colon groups are an IPv6 address, not a hardware address,
// as ARCHITECTURE.md documents (2.0 B2).
func TestOneDigitGroupsAreIPv6(t *testing.T) {
	k, v, err := ParseTarget("1:2:3:4:5:6:7:8")
	if err != nil || k != entity.TargetIP || v != "1:2:3:4:5:6:7:8" {
		t.Errorf("ParseTarget = %v %q %v, want the IPv6 address", k, v, err)
	}
}
