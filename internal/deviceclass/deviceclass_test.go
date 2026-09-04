package deviceclass

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestNormalizeResolvesTheCollisions(t *testing.T) {
	// Every one of these pairs existed in the tree simultaneously and split a
	// bucket in two.
	cases := map[string]string{
		"nas": NAS, "NAS": NAS,
		"server": Server, "Server": Server,
		"media server": Server, "MediaServer": Server,
		"switch": Switch, "UniFi Switch": Switch,
		"UniFi Gateway": RouterGateway, "router / gateway": RouterGateway,
		"UniFi Access Point": AccessPoint,
		"Container":          Container, "Virtual Machine": VirtualMachine,
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

// The granularity decision: specificity belongs in the model, not the class.
func TestNormalizeAppliesGranularityDecision(t *testing.T) {
	cases := map[string]string{
		"single-board computer":  Computer,
		"SBC":                    Computer,
		"workstation":            Computer,
		"smart light":            IoTDevice,
		"smart plug / switch":    IoTDevice,
		"thermostat":             IoTDevice,
		"garage door controller": IoTDevice,
		"Apple mobile device":    MobileDevice,
		"mobile phone":           MobileDevice,
		"tablet":                 MobileDevice,
		"smartwatch":             Wearable,
		"smart speaker":          Speaker,
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

// "smart plug / switch" must not become a NETWORK switch. The fuzzy layer
// contains a "switch" needle, so alias precedence is what protects this.
func TestSmartPlugIsNotANetworkSwitch(t *testing.T) {
	if got := Normalize("smart plug / switch"); got != IoTDevice {
		t.Errorf("Normalize(smart plug / switch) = %q, want %q — a plug is not a switch", got, IoTDevice)
	}
}

// A statement about TCP behaviour is not a statement about what a device is.
func TestBehaviouralNonClassIsDropped(t *testing.T) {
	if got := Normalize("firewalled / embedded device"); got != "" {
		t.Errorf("Normalize = %q, want empty — silence is not a device class", got)
	}
}

// Third-party taxonomies phrase things their own way; a slightly off class is
// more useful than none, so unknown values pass through rather than vanish.
func TestUnknownValuesSurvive(t *testing.T) {
	if got := Normalize("Quantum Flux Capacitor"); got != "Quantum Flux Capacitor" {
		t.Errorf("Normalize dropped an unknown class: %q", got)
	}
	if got := Normalize("Smart Thermostat v2"); got != IoTDevice {
		t.Errorf("fuzzy match failed for a third-party phrasing: %q", got)
	}
	if got := Normalize(""); got != "" {
		t.Errorf("Normalize(empty) = %q", got)
	}
}

func TestNormalizeIsIdempotent(t *testing.T) {
	for _, c := range All() {
		if got := Normalize(c); got != c {
			t.Errorf("Normalize(%q) = %q — canonical values must be fixed points", c, got)
		}
		if got := Normalize(Normalize(c)); got != c {
			t.Errorf("Normalize is not idempotent for %q", c)
		}
	}
}

// THE GUARD THAT STOPS THE VOCABULARY FORKING AGAIN.
//
// Scans Tessera's own source for the device-class literals it emits and requires
// every one to normalise into the vocabulary. Four classes were added during
// 1.0.1 by following the example of the code around them; this makes that a
// build failure rather than a habit.
func TestEmittedClassesAreInTheVocabulary(t *testing.T) {
	root := "../.."
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`AttrDeviceClass,\s*"([^"]+)"`),
		regexp.MustCompile(`dev\.add\("([^"]+)"`),
		regexp.MustCompile(`deviceClass\s*[:=]\s*"([^"]+)"`),
		regexp.MustCompile(`return\s+"([^"]+)",\s*pick\(os`),
		// The (class, os[, precise]) tuple shape the passive mDNS classifiers
		// return. This was the blind spot: parse.go kept emitting a retired
		// class for a full release because none of the patterns above matched.
		regexp.MustCompile(`(?m)return\s+"([^"]+)",\s*"[^"]*"(?:,\s*(?:true|false))?\s*$`),
	}

	seen := map[string][]string{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		if strings.Contains(path, "/deviceclass/") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, re := range patterns {
			for _, m := range re.FindAllStringSubmatch(string(b), -1) {
				seen[m[1]] = append(seen[m[1]], path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 {
		t.Fatal("scanned no class literals — the guard is not actually looking at anything")
	}

	for lit, paths := range seen {
		// Ignore obvious non-classes the broad patterns pick up (MACs, ports).
		if lit == "" || strings.Count(lit, ":") >= 3 || strings.HasPrefix(lit, "tcp/") {
			continue
		}
		got := Normalize(lit)
		if got == "" {
			continue // deliberately dropped
		}
		if !IsCanonical(got) {
			t.Errorf("device class %q (in %s) normalises to %q, which is not in the vocabulary.\n"+
				"Either use an existing class, or add one — the bar is that it must change what an "+
				"operator would DO with the device, not merely what it is.",
				lit, strings.Join(paths, ", "), got)
		}
	}
}

// ── regressions from the 1.1 review ─────────────────────────────────────────

// A home-automation "switch" is not network infrastructure, and a desk phone is
// not somebody's mobile. Both were misfiled by needle ordering.
func TestNormalizeThirdPartyPhrasings(t *testing.T) {
	cases := map[string]string{
		"Smart Switch":      IoTDevice,
		"Dimmer Switch":     IoTDevice,
		"Wall Switch":       IoTDevice,
		"light switch":      IoTDevice,
		"Smart Plug/Switch": IoTDevice,
		"Cisco VoIP Phone":  VoIPDevice,
		"VoIP Phone/ATA":    VoIPDevice,
		"Polycom IP Phone":  VoIPDevice,
		// And the infrastructure meaning must still win when it is meant.
		"Netgear Managed Switch": Switch,
		"24-port PoE switch":     Switch,
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}
