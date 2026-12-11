package fixture

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/breed007/Tessera/internal/entity"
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

// ReportInput is everything a report is built from, in original
// (unredacted) values.
type ReportInput struct {
	StableID     string                    // the host's stable id
	Observations []observation.Observation // every observation keyed to the host
	Merges       []Merge                   // merge links that fold other keys into the host
	Corrections  []Correction              // the host's disagreements
	// Known is every other hostname and display name the install knows. A
	// banner on this device can quote a neighbor's name, which the fixture's
	// own evidence never registers.
	Known []string
	// Vocabulary is the install's classification values (OS, model, vendor,
	// class, firmware). A neighbor named like a word in one is treated as
	// that word, not as a name (Redactor.KnowOthers).
	Vocabulary []string
	Version    string // the running build, quoted in the issue
}

// NewReport builds a correction report for one host. The same input always
// gives the same bytes.
//
// A hostname correction is not asserted in the expect block. The operator's
// hostname is not in the evidence, so redaction gives it a name of its own
// that no replay can produce; asserting it would make the fixture fail for a
// reason no fix can address. The issue text still shows it.
func NewReport(in ReportInput) Report {
	evidence := make([]observation.Observation, 0, len(in.Observations))
	var ownNames []string
	for _, o := range in.Observations {
		if o.Source != observation.SourceManual {
			evidence = append(evidence, o)
			continue
		}
		// What the operator called the device is removed from free text
		// wherever it appears, like any hostname.
		if o.Attribute == observation.AttrDisplayName || o.Attribute == observation.AttrHostname {
			ownNames = append(ownNames, o.Value)
		}
	}
	f := FromObservations("correction", evidence)
	f.Description = "Correction report: the operator overrode what Tessera concluded about this device."
	f.Merges = append([]Merge(nil), in.Merges...)
	want := map[string]string{"stable_id": in.StableID}
	for _, c := range in.Corrections {
		if c.Attribute == string(observation.AttrHostname) {
			ownNames = append(ownNames, c.Operator)
			continue
		}
		want[c.Attribute] = c.Operator
	}
	f.Expect = Expect{Hosts: []map[string]string{want}}

	r := NewRedactor()
	r.Know(ownNames...)
	r.KnowOthers(sortedUnique(in.Known)...)
	r.Vocabulary(in.Vocabulary...)
	r.Redact(f)

	// The operator's values are read back from the redacted expectation;
	// Tessera's go through the same redactor, so a hostname both sides
	// mention is renamed the same way in each.
	got := f.Expect.Hosts[0]
	redacted := make([]Correction, 0, len(in.Corrections))
	for _, c := range in.Corrections {
		rc := c
		if c.Attribute == string(observation.AttrHostname) {
			rc.Operator = r.host(c.Operator)
			rc.Tessera = r.host(c.Tessera)
		} else {
			rc.Operator = got[c.Attribute]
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
		Issue:       issueText(f.Name, redacted, in.Version),
	}
}

// SnapshotVocabulary returns the install's classification values: every
// host's class, OS, OS version, model and firmware, and every interface's
// vendor, sorted and without repeats. See Redactor.Vocabulary.
func SnapshotVocabulary(snap entity.Snapshot) []string {
	var out []string
	for _, h := range snap.Hosts {
		out = append(out, h.DeviceClass, h.OSGuess, h.OSVersion, h.Model, h.Firmware)
	}
	for _, i := range snap.Interfaces {
		out = append(out, i.OUIVendor)
	}
	return sortedUnique(out)
}

func sortedUnique(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	n := 0
	for i, s := range out {
		if i == 0 || s != out[n-1] {
			out[n] = s
			n++
		}
	}
	return out[:n]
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
		if b.Len() >= maxSlug {
			break
		}
	}
	return strings.TrimRight(b.String(), "-")
}

// maxSlug caps the fixture name taken from a hand-typed value.
const maxSlug = 40

// reportNote records the disagreement inside the fixture, so it still makes
// sense to a reader who never sees the issue.
func reportNote(cs []Correction) string {
	lines := make([]string, 0, len(cs)+2)
	lines = append(lines, "The expect block holds the operator's values. Tessera concluded otherwise:")
	hostname := false
	for _, c := range cs {
		lines = append(lines, fmt.Sprintf("%s: Tessera %q (%s); operator %q",
			c.Attribute, clean(c.Tessera), verdictBasis(c), clean(c.Operator)))
		hostname = hostname || c.Attribute == string(observation.AttrHostname)
	}
	if hostname {
		lines = append(lines, "The hostname is not asserted: redaction renames it, and the operator's name is not in the evidence.")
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
	hostname := false
	for _, c := range cs {
		label := attrLabels[c.Attribute]
		if label == "" {
			label = cell(c.Attribute)
		}
		op := "(cleared)"
		if c.Operator != "" {
			op = cell(c.Operator)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", label, cell(c.Tessera), cell(verdictBasis(c)), op)
		hostname = hostname || c.Attribute == string(observation.AttrHostname)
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
	if hostname {
		b.WriteString("\nThe hostname correction is not in the expect block: redaction renames hostnames, " +
			"and the operator's name is not in the evidence, so no replay could produce it.\n")
	}
	return b.String()
}

// maxCell caps a value quoted in the issue text, in characters.
const maxCell = 200

// clean removes what must not reach a reader as typed: control characters,
// and format characters such as the bidirectional overrides that make text
// display in an order other than the one it is stored in. Runs of space
// collapse to one, and the result is capped at maxCell characters.
func clean(v string) string {
	var b strings.Builder
	n := 0
	space := false
	for _, r := range v {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			if r == '\n' || r == '\r' || r == '\t' {
				space = b.Len() > 0
			}
			continue
		}
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if n >= maxCell {
			b.WriteString("…")
			break
		}
		if space {
			b.WriteByte(' ')
			n++
			space = false
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// cell makes a value safe inside a Markdown table cell of an issue. It is
// cleaned, then set as inline code, where Markdown renders no HTML, links
// no @mention and starts no list or heading. A backtick would end the code
// span, so it becomes an apostrophe; a pipe would end the cell, so it is
// escaped, which tables honor inside code.
func cell(v string) string {
	v = clean(v)
	if v == "" {
		return "(none)"
	}
	v = strings.ReplaceAll(v, "`", "'")
	v = strings.ReplaceAll(v, "|", `\|`)
	return "`" + v + "`"
}
