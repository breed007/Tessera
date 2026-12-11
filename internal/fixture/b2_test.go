package fixture

import (
	"strings"
	"testing"
)

// The fixed word list (2.0 B2). A device named only with product words is
// named after its product, and the product in an OS string is evidence, so it
// stays. A first name is no product: a device called after a person is
// removed wherever its name appears.
func TestCommonWordsKeepProductsAndDropFirstNames(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		kept       bool
	}{
		{"unifi-pro", "Ubiquiti UniFi-Pro 5.1 Linux", true},
		{"udm-unifi", "Ubiquiti udm-unifi 5.1 Linux", true},
		{"arlo", "Linux arlo 6.1", false},
		{"shelly", "Linux shelly 6.1", false},
	} {
		r := NewRedactor()
		r.host(tc.name)
		got := r.scrubText(tc.text)
		if kept := strings.Contains(strings.ToLower(got), tc.name); kept != tc.kept {
			t.Errorf("%q named %q: scrubbed to %q, want kept=%v", tc.text, tc.name, got, tc.kept)
		}
	}
}
