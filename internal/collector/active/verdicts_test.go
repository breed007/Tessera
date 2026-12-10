package active

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/breed007/Tessera/internal/observation"
)

// verdictAttrs are the attributes that say what a device is.
var verdictAttrs = map[string]bool{
	"AttrDeviceClass": true, "AttrOSGuess": true, "AttrOSVersion": true, "AttrModel": true,
}

// auditVerdicts reports every rule that reaches the confident band from an
// open port alone.
func auditVerdicts(rules map[string]verdictRule) []string {
	var problems []string
	for name, r := range rules {
		if r.evidence == EvidencePort && r.confidence >= observation.ConfidentBand {
			problems = append(problems, fmt.Sprintf("%s: %d from an open port alone (the confident band starts at %d)",
				name, r.confidence, observation.ConfidentBand))
		}
	}
	sort.Strings(problems)
	return problems
}

// verdictEmits finds every emit in this package's source that states a
// device class, OS, version or model, and returns its confidence expression
// with its position.
func verdictEmits(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok || len(lit.Elts) != 6 {
				return true
			}
			if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "emit" {
				return true
			}
			// emit{source, subjectType, subject, attr, value, confidence}
			sel, ok := lit.Elts[3].(*ast.SelectorExpr)
			if !ok || !verdictAttrs[sel.Sel.Name] {
				return true
			}
			out[fset.Position(lit.Pos()).String()] = types.ExprString(lit.Elts[5])
			return true
		})
	}
	return out
}

// portGatedEmits returns the confidence expressions of verdicts emitted
// directly inside an `if open[...]` block, with no call that could read
// anything from the device first. That is the shape of a verdict resting on
// an open port alone, whatever the registry claims about it.
func portGatedEmits(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "prober.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(file, func(n ast.Node) bool {
		ifs, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		idx, ok := ifs.Cond.(*ast.IndexExpr)
		if !ok {
			return true
		}
		if id, ok := idx.X.(*ast.Ident); !ok || id.Name != "open" {
			return true
		}
		for _, st := range ifs.Body.List {
			es, ok := st.(*ast.ExprStmt)
			if !ok {
				continue
			}
			call, ok := es.X.(*ast.CallExpr)
			if !ok || len(call.Args) != 3 {
				continue
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "record" {
				continue
			}
			lit, ok := call.Args[2].(*ast.CompositeLit)
			if !ok || len(lit.Elts) != 6 {
				continue
			}
			if sel, ok := lit.Elts[3].(*ast.SelectorExpr); ok && verdictAttrs[sel.Sel.Name] {
				out[fset.Position(lit.Pos()).String()] = types.ExprString(lit.Elts[5])
			}
		}
		return true
	})
	return out
}

// The registry's evidence is checked, not trusted, for the shape that matters:
// a verdict recorded straight from an open-port check is port-only.
func TestPortGatedVerdictsAreDeclaredPortOnly(t *testing.T) {
	gated := portGatedEmits(t)
	if len(gated) == 0 {
		t.Fatal("found no port-gated verdicts; lockdownd should be one, so the scan is broken")
	}
	for pos, conf := range gated {
		if r, ok := verdictRules[conf]; !ok || r.evidence != EvidencePort {
			t.Errorf("%s: %s is recorded straight from an open port but is not declared EvidencePort", pos, conf)
		}
	}
}

// Ports are evidence, not identity (2.0 E3). Every prober verdict is
// registered with what it rests on, and none that rests on an open port alone
// reaches the confident band. A new rule that is not registered fails here,
// and so does a registered port-only rule above the cap.
func TestProberVerdictAudit(t *testing.T) {
	emits := verdictEmits(t)
	if len(emits) < 10 {
		t.Fatalf("found only %d verdict emits; the source scan is not seeing the prober", len(emits))
	}
	for pos, conf := range emits {
		if _, ok := verdictRules[conf]; !ok {
			t.Errorf("%s: a device verdict at confidence %q is not registered in verdictRules; say what it rests on", pos, conf)
		}
	}
	for _, p := range auditVerdicts(verdictRules) {
		t.Error(p)
	}
}

// The audit catches a planted port-only rule.
func TestProberVerdictAuditCatchesAPlantedRule(t *testing.T) {
	planted := map[string]verdictRule{}
	for k, v := range verdictRules {
		planted[k] = v
	}
	planted["confPlantedPortGuess"] = verdictRule{confidence: 80, evidence: EvidencePort}
	if p := auditVerdicts(planted); len(p) != 1 || !strings.Contains(p[0], "confPlantedPortGuess") {
		t.Errorf("a planted port-only rule at 80 was not reported: %v", p)
	}
}
