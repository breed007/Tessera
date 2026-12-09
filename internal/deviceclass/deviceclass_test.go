package deviceclass

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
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

// A statement about TCP behavior is not a statement about what a device is.
func TestBehavioralNonClassIsDropped(t *testing.T) {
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
// every one to normalize into the vocabulary. Four classes were added during
// 1.0.1 by following the example of the code around them; this makes that a
// build failure rather than a habit.
func TestEmittedClassesAreInTheVocabulary(t *testing.T) {
	seen, err := emittedClassLiterals("../..")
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
			t.Errorf("device class %q (in %s) normalizes to %q, which is not in the vocabulary.\n"+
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

// emittedClassLiterals scans Go source under root (skipping tests and this
// package) for the device-class literals Tessera emits.
//
// Two methods, because neither alone sees everything. The regexes catch class
// literals at call sites (dev.add, AttrDeviceClass, struct fields). The syntax
// walk catches what the regexes cannot: any string literal returned as the
// first result of a function whose name contains "class" (classifyCastModel,
// deviceClass, classifyAppleModel). Those returned "camera" or "UniFi Switch"
// as a bare `return "…"`, which no regex here matched, so a retired class
// could ship from one of them unnoticed.
func emittedClassLiterals(root string) (map[string][]string, error) {
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`AttrDeviceClass,\s*"([^"]+)"`),
		regexp.MustCompile(`dev\.add\("([^"]+)"`),
		regexp.MustCompile(`deviceClass\s*[:=]\s*"([^"]+)"`),
		regexp.MustCompile(`return\s+"([^"]+)",\s*pick\(os`),
		// The (class, os[, precise]) tuple shape the passive mDNS classifiers
		// return. parse.go kept emitting a retired class for a full release
		// because none of the patterns above matched it.
		regexp.MustCompile(`(?m)return\s+"([^"]+)",\s*"[^"]*"(?:,\s*(?:true|false))?\s*$`),
	}
	seen := map[string][]string{}
	fset := token.NewFileSet()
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
		file, err := parser.ParseFile(fset, path, b, 0)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !strings.Contains(strings.ToLower(fn.Name.Name), "class") {
				continue
			}
			if !firstResultIsString(fn.Type) {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if _, nested := n.(*ast.FuncLit); nested {
					return false // a closure's returns are not this function's
				}
				ret, ok := n.(*ast.ReturnStmt)
				if !ok || len(ret.Results) == 0 {
					return true
				}
				if lit, ok := ret.Results[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					if v, err := strconv.Unquote(lit.Value); err == nil {
						seen[v] = append(seen[v], path)
					}
				}
				return true
			})
		}
		return nil
	})
	return seen, err
}

func firstResultIsString(ft *ast.FuncType) bool {
	if ft.Results == nil || len(ft.Results.List) == 0 {
		return false
	}
	id, ok := ft.Results.List[0].Type.(*ast.Ident)
	return ok && id.Name == "string"
}

// The guard has to see a planted class function, or it is not guarding.
func TestVocabularyGuardSeesClassFunctionReturns(t *testing.T) {
	dir := t.TempDir()
	src := `package planted

func classifyWidget(model string) string {
	if model == "" {
		return ""
	}
	return "flux capacitor"
}

func classifyPair(model string) (dev, os string) {
	return "quantum toaster", os
}
`
	if err := os.WriteFile(filepath.Join(dir, "planted.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	seen, err := emittedClassLiterals(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"flux capacitor", "quantum toaster"} {
		if _, ok := seen[want]; !ok {
			t.Errorf("planted class %q was not found; saw %v", want, seen)
		}
	}
	for lit := range seen {
		if IsCanonical(Normalize(lit)) && lit != "" {
			t.Errorf("planted literal %q unexpectedly normalizes into the vocabulary", lit)
		}
	}
}
