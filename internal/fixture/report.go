package fixture

import (
	"fmt"
	"strings"

	"github.com/breed007/Tessera/internal/observation"
)

// Correction reports (2.0 E7).
//
// When an operator overrides what Tessera concluded about a device, the
// override is the most useful bug report Tessera will ever get: a person who
// knows the device has said what it is, and the log holds the evidence that
// led Tessera somewhere else. A report packages the two for an issue: the
// evidence as a redacted fixture, and the disagreement as issue text.
//
// Nothing here sends anything. The report is handed to the operator to read,
// copy or download, and posting it is their decision.
//
// THE OPERATOR'S VALUES BECOME THE EXPECTATION. Manual observations are left
// out of the fixture: replayed, they would win, and the fixture would pass
// whatever Tessera's rules did. With them gone, the expect block holds the
// operator's answer, so the fixture is a failing test that describes the bug
// until a change makes Tessera reach that answer on its own.
//
// EVERYTHING PASSES THROUGH THE REDACTOR. The issue text is built only from
// values the fixture's own Redactor has already rewritten, so the issue and
// the fixture name a device the same way and neither carries an original.

// Correction is one disagreement on one host: what the operator set by hand
// and what Tessera would have shown without it.
type Correction struct {
	Attribute  string   `json:"attribute"` // device_class | os_guess | model | hostname
	Operator   string   `json:"operator"`
	Tessera    string   `json:"tessera"`
	Source     string   `json:"source"`
	Confidence int      `json:"confidence"`
	Rules      []string `json:"rules,omitempty"`
}

// Report is a redacted fixture and the issue text that goes with it.
type Report struct {
	Name        string       `json:"name"`
	Fixture     *Fixture     `json:"fixture"`
	Corrections []Correction `json:"corrections"` // redacted, as quoted in Issue
	Issue       string       `json:"issue"`
}

// NewReport builds a correction report for one host from its slice of the log.
// stableID is the host's stable id, obs every observation keyed to the host,
// corrections its disagreements in the original (unredacted) values, and
// version the running build, quoted in the issue.
func NewReport(stableID string, obs []observation.Observation, corrections []Correction, version string) Report {
	evidence := make([]observation.Observation, 0, len(obs))
	for _, o := range obs {
		if o.Source != observation.SourceManual {
			evidence = append(evidence, o)
		}
	}
	f := FromObservations("correction", evidence)
	f.Description = "Correction report: the operator overrode what Tessera concluded about this device."
	want := map[string]string{"stable_id": stableID}
	for _, c := range corrections {
		want[c.Attribute] = c.Operator
	}
	f.Expect = Expect{Hosts: []map[string]string{want}}

	r := NewRedactor()
	r.Redact(f)

	// The operator's values are read back from the redacted expectation;
	// Tessera's go through the same redactor, so a hostname both sides
	// mention is renamed the same way in each.
	got := f.Expect.Hosts[0]
	redacted := make([]Correction, 0, len(corrections))
	for _, c := range corrections {
		rc := c
		rc.Operator = got[c.Attribute]
		if c.Attribute == string(observation.AttrHostname) {
			rc.Tessera = r.host(c.Tessera)
		} else {
			rc.Tessera = r.scrubText(c.Tessera)
		}
		rc.Rules = append([]string(nil), c.Rules...)
		redacted = append(redacted, rc)
	}

	f.Name = reportName(redacted)
	f.Note = reportNote(redacted)
	return Report{
		Name:        f.Name,
		Fixture:     f,
		Corrections: redacted,
		Issue:       issueText(f.Name, redacted, version),
	}
}

// reportName names the fixture after the operator's answer, which says what
// the device is without saying whose it is: correction-printer.
func reportName(cs []Correction) string {
	for _, attr := range []string{"device_class", "os_guess", "model"} {
		for _, c := range cs {
			if c.Attribute == attr && c.Operator != "" {
				if s := slug(c.Operator); s != "" {
					return "correction-" + s
				}
			}
		}
	}
	return "correction"
}

func slug(v string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(v) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash && b.Len() > 0:
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// reportNote records the disagreement inside the fixture, so it still makes
// sense to a reader who never sees the issue.
func reportNote(cs []Correction) string {
	lines := make([]string, 0, len(cs)+1)
	lines = append(lines, "The expect block holds the operator's values. Tessera concluded otherwise:")
	for _, c := range cs {
		lines = append(lines, fmt.Sprintf("%s: Tessera %q (%s); operator %q", c.Attribute, c.Tessera, verdictBasis(c), c.Operator))
	}
	return strings.Join(lines, "\n")
}

// verdictBasis is how Tessera reached a verdict: its source, confidence and
// rules.
func verdictBasis(c Correction) string {
	s := fmt.Sprintf("%s, confidence %d", c.Source, c.Confidence)
	if len(c.Rules) > 0 {
		s += ", rules " + strings.Join(c.Rules, ", ")
	}
	return s
}

var attrLabels = map[string]string{
	"device_class": "Device class",
	"os_guess":     "Operating system",
	"model":        "Model",
	"hostname":     "Hostname",
}

// issueText is the body of an issue for the report. It is plain Markdown the
// operator pastes into the tracker, with the fixture attached beside it.
func issueText(name string, cs []Correction, version string) string {
	if version == "" {
		version = "unknown"
	}
	var b strings.Builder
	b.WriteString("### Tessera identified a device differently from its operator\n\n")
	fmt.Fprintf(&b, "Tessera version: %s\n\n", cell(version))
	b.WriteString("| Field | Tessera concluded | How | Operator set |\n")
	b.WriteString("|---|---|---|---|\n")
	for _, c := range cs {
		label := attrLabels[c.Attribute]
		if label == "" {
			label = c.Attribute
		}
		op := c.Operator
		if op == "" {
			op = "(cleared)"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", label, cell(c.Tessera), cell(verdictBasis(c)), cell(op))
	}
	b.WriteString("\n### What the device is\n\n")
	b.WriteString("<!-- Make and model, and anything that would let Tessera tell. -->\n\n")
	b.WriteString("### Fixture\n\n")
	fmt.Fprintf(&b, "Attached: `%s.json`. Tessera redacted it: addresses, MAC addresses and hostnames "+
		"are replaced, and operator annotations are removed. Values typed by hand, such as a model, "+
		"are kept as typed. Read it before you post it.\n\n", name)
	b.WriteString("Its expect block holds the operator's values, so it fails until Tessera reaches them on its own. " +
		"To replay it, copy it into `internal/reconcile/testdata/fixtures/` and run " +
		"`go test ./internal/reconcile -run TestIdentificationCorpus`. A verdict that rested on a hostname " +
		"may not reproduce, because redaction renames hostnames.\n")
	return b.String()
}

// cell makes a value safe inside a Markdown table cell.
func cell(v string) string {
	v = strings.ReplaceAll(v, "\r", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	v = strings.ReplaceAll(v, "|", `\|`)
	if v == "" {
		return "(none)"
	}
	return v
}
