package fixture

import (
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// All values below are synthetic: RFC 5737 addresses, the RFC 7042
// documentation MAC range, invented names.

var reportT0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// The F2 leak test, run on a correction report (2.0 E7): the same identifiers
// in the evidence, operator annotations that quote them, and disagreements
// whose values quote them too. Nothing original may survive in the fixture,
// the corrections or the issue text.
func TestReportLeakSweep(t *testing.T) {
	const subjMAC = "00:00:5e:00:53:01"
	obs := leakSweepFixture().Replay(reportT0)
	manual := func(attr observation.Attribute, v string) {
		obs = append(obs, observation.Observation{
			ObservedAt: reportT0.Add(time.Hour), Source: observation.SourceManual,
			SubjectType: observation.SubjectMAC, Subject: subjMAC,
			Attribute: attr, Value: v, Confidence: 100,
		})
	}
	manual(observation.AttrDisplayName, "Zoë's printer by the vault")
	manual(observation.AttrNotes, "élodie-pc owner, smithfamily")
	manual(observation.AttrDeviceClass, "printer")
	manual(observation.AttrHostname, "élodie-pc")

	rep := NewReport(ReportInput{
		StableID:     "mac:" + subjMAC,
		Observations: obs,
		Corrections: []Correction{
			{Attribute: "device_class", Operator: "printer", Tessera: "computer", Source: "inferred", Confidence: 40,
				Rules: []string{"port:smb", "hostname:pc"}},
			{Attribute: "hostname", Operator: "élodie-pc", Tessera: "vault", Source: "passive_dhcp", Confidence: 80},
			{Attribute: "model", Operator: "Widget 4K", Tessera: "Widget at 198.51.100.7 for vault.smithfamily.example", Source: "passive_mdns", Confidence: 70},
			{Attribute: "os_guess", Operator: "", Tessera: "Linux on İSTANBUL-TV", Source: "active_tcp", Confidence: 60},
		},
		Version: "2.0.0-test",
	})

	blob := strings.ToLower(string(mustJSON(t, rep)))
	for _, bad := range leakSweepOriginals {
		if strings.Contains(blob, bad) {
			t.Errorf("report still contains %q", bad)
		}
	}
	if !rep.Fixture.Redacted {
		t.Error("report fixture is not marked redacted")
	}
	for _, o := range rep.Fixture.Observations {
		if o.Source == string(observation.SourceManual) {
			t.Errorf("manual observation in the report fixture: %+v", o)
		}
	}

	// The operator's answer is the expectation, except the hostname, which
	// no replay can produce. The issue quotes the same redacted names as the
	// fixture.
	want := rep.Fixture.Expect.Hosts[0]
	if want["device_class"] != "printer" || want["model"] != "Widget 4K" || want["os_guess"] != "" {
		t.Errorf("expectation = %v, want the operator's values", want)
	}
	if _, ok := want["hostname"]; ok {
		t.Errorf("expectation asserts a hostname: %v", want)
	}
	if !strings.HasPrefix(want["stable_id"], "mac:00:00:5e:") || strings.HasSuffix(want["stable_id"], "53:01") {
		t.Errorf("stable id not redacted: %q", want["stable_id"])
	}
	host := rep.Corrections[1]
	if !strings.HasPrefix(host.Tessera, "host-") || !strings.HasPrefix(host.Operator, "host-") || host.Tessera == host.Operator {
		t.Errorf("hostnames = %q vs %q, want two distinct replacements", host.Tessera, host.Operator)
	}
	var registered string
	for _, o := range rep.Fixture.Observations {
		if o.Attribute == "hostname" && o.Subject != "" {
			registered = o.Value
			break
		}
	}
	if registered != host.Tessera {
		t.Errorf("issue names Tessera's hostname %q, fixture names it %q", host.Tessera, registered)
	}
	for _, s := range []string{"| Device class | `computer` | `inferred, confidence 40, rules port:smb, hostname:pc` | `printer` |",
		"| Operating system |", "(cleared)", "2.0.0-test", rep.Name + ".json", "hostname correction is not in the expect block"} {
		if !strings.Contains(rep.Issue, s) {
			t.Errorf("issue text lacks %q:\n%s", s, rep.Issue)
		}
	}
	if rep.Name != "correction-printer" {
		t.Errorf("name = %q, want correction-printer", rep.Name)
	}
}

// zebulonInput is a hostname the operator typed that the evidence never
// carries, quoted in the hand-typed model and OS, with addresses in free
// text that are numbered as they are met.
func zebulonInput() ReportInput {
	const mac = "00:00:5e:00:53:01"
	return ReportInput{
		StableID: "mac:" + mac,
		Observations: []observation.Observation{
			{ID: 1, ObservedAt: reportT0, Source: observation.SourceActiveARP, SubjectType: observation.SubjectMAC, Subject: mac,
				Attribute: observation.AttrIPBinding, Value: "192.0.2.10", Confidence: 96},
			{ID: 2, ObservedAt: reportT0, Source: observation.SourcePassiveDHCP, SubjectType: observation.SubjectMAC, Subject: mac,
				Attribute: observation.AttrHostname, Value: "porchcam", Confidence: 80},
			{ID: 3, ObservedAt: reportT0, Source: observation.SourceManual, SubjectType: observation.SubjectMAC, Subject: mac,
				Attribute: observation.AttrHostname, Value: "zebulon-laptop", Confidence: 100},
		},
		Corrections: []Correction{
			{Attribute: "hostname", Operator: "zebulon-laptop", Tessera: "porchcam", Source: "passive_dhcp", Confidence: 80},
			{Attribute: "model", Operator: "zebulon-laptop MacBook at 192.0.2.77", Tessera: "Widget", Source: "unifi", Confidence: 80},
			{Attribute: "os_guess", Operator: "macOS on zebulon-laptop 192.0.2.78", Tessera: "Linux", Source: "active_tcp", Confidence: 60},
		},
		Version: "test",
	}
}

// A hostname that only the operator's expectation names is redacted
// wherever it is quoted, on every run, and the same input gives the same
// bytes every time. Before the fix the expectation was rewritten in map
// order: a quarter of runs leaked the name, and addresses were numbered
// differently from run to run.
func TestReportIsDeterministicAndNeverLeaksATypedHostname(t *testing.T) {
	var first string
	for i := 0; i < 200; i++ {
		b := string(mustJSON(t, NewReport(zebulonInput())))
		if strings.Contains(strings.ToLower(b), "zebulon") {
			t.Fatalf("run %d leaks the typed hostname: %s", i, b)
		}
		for _, ip := range []string{"192.0.2.10", "192.0.2.77", "192.0.2.78"} {
			if strings.Contains(b, ip) {
				t.Fatalf("run %d leaks %s", i, ip)
			}
		}
		if i == 0 {
			first = b
		} else if b != first {
			t.Fatalf("run %d differs from the first:\n%s\n%s", i, first, b)
		}
	}
}

// A banner can quote another device's hostname or display name; the names
// the install knows are removed too, and so is this device's own display
// name.
func TestReportRemovesNeighborAndDisplayNames(t *testing.T) {
	in := zebulonInput()
	const mac = "00:00:5e:00:53:01"
	in.Observations = append(in.Observations,
		observation.Observation{ID: 4, ObservedAt: reportT0, Source: observation.SourceActiveTCP, SubjectType: observation.SubjectIPv4,
			Subject: "192.0.2.10", Attribute: observation.AttrServiceBanner, Value: "tcp/22|backup to quillon-nas for Marigold's Desk", Confidence: 75},
		observation.Observation{ID: 5, ObservedAt: reportT0, Source: observation.SourceManual, SubjectType: observation.SubjectMAC,
			Subject: mac, Attribute: observation.AttrDisplayName, Value: "Tamsin's tablet", Confidence: 100},
	)
	in.Corrections[1].Operator = "Tamsin's tablet, the big one"
	in.Known = []string{"quillon-nas", "Marigold's Desk", "tv", "42"}
	rep := NewReport(in)
	b := strings.ToLower(string(mustJSON(t, rep)))
	for _, bad := range []string{"quillon", "marigold", "tamsin"} {
		if strings.Contains(b, bad) {
			t.Errorf("report leaks %q", bad)
		}
	}
	if !strings.Contains(b, "tcp/22|backup to host-") {
		t.Errorf("banner lost its shape: %s", b)
	}
}

// The issue text is pasted into a tracker: no control or bidirectional
// characters reach it, and values sit in code spans, where no HTML renders
// and no @mention notifies anyone.
func TestIssueTextNeutralizesTypedValues(t *testing.T) {
	in := zebulonInput()
	in.Corrections = []Correction{{Attribute: "model", Source: "unifi", Tessera: "W",
		Operator: "<img src=x onerror=alert(1)> @octocat a\x1b[31mred\x00nul\u202eevil`tick|pipe" + strings.Repeat("A", 1<<16)}}
	rep := NewReport(in)
	for _, bad := range []string{"\x1b", "\x00", "\u202e"} {
		if strings.Contains(rep.Issue, bad) || strings.Contains(rep.Fixture.Note, bad) {
			t.Errorf("issue or note carries %q", bad)
		}
	}
	var row string
	for _, l := range strings.Split(rep.Issue, "\n") {
		if strings.HasPrefix(l, "| Model |") {
			row = l
		}
	}
	if !strings.Contains(row, "| `<img src=x onerror=alert(1)> @octocat a[31mrednulevil'tick\\|pipe") {
		t.Errorf("model row not neutralized: %.200q", row)
	}
	if len(row) > 600 || len(rep.Name) > len("correction-")+maxSlug {
		t.Errorf("row is %d bytes, name %d: not capped", len(row), len(rep.Name))
	}
}

func TestCellEscapesTableSyntax(t *testing.T) {
	if got := cell("a|b\nc"); got != "`a\\|b c`" {
		t.Errorf("cell = %q", got)
	}
	if got := cell(""); got != "(none)" {
		t.Errorf("empty cell = %q", got)
	}
}

// A merged device's merge travels with its fixture, redacted like the
// keys it joins.
func TestReportCarriesMerges(t *testing.T) {
	in := zebulonInput()
	in.Merges = []Merge{{Secondary: "ip:192.0.2.10", Primary: "mac:00:00:5e:00:53:01"}}
	rep := NewReport(in)
	if len(rep.Fixture.Merges) != 1 {
		t.Fatalf("merges = %v", rep.Fixture.Merges)
	}
	m := rep.Fixture.Merges[0]
	if m.Primary != rep.Fixture.Expect.Hosts[0]["stable_id"] || !strings.HasPrefix(m.Secondary, "ip:") || strings.Contains(m.Secondary, "192.0.2.10") {
		t.Errorf("merge = %+v, want it redacted like the host", m)
	}
}

// Sub-second order survives capture: two reports in one second keep their
// order and their exact offsets, so the later one still wins on replay.
func TestFromObservationsKeepsSubSecondOrder(t *testing.T) {
	obs := []observation.Observation{
		{ID: 9, ObservedAt: reportT0.Add(1500 * time.Millisecond), Value: "b"},
		{ID: 8, ObservedAt: reportT0.Add(1500 * time.Millisecond), Value: "a"},
		{ID: 1, ObservedAt: reportT0, Value: "first"},
		{ID: 7, ObservedAt: reportT0.Add(1200 * time.Millisecond), Value: "c"},
	}
	f := FromObservations("t", obs)
	var got []string
	for _, o := range f.Observations {
		got = append(got, o.Value)
	}
	if strings.Join(got, ",") != "first,c,a,b" {
		t.Errorf("order = %v, want first,c,a,b", got)
	}
	back := f.Replay(reportT0)
	if !back[1].ObservedAt.Equal(reportT0.Add(1200*time.Millisecond)) || !back[3].ObservedAt.Equal(reportT0.Add(1500*time.Millisecond)) {
		t.Errorf("offsets lost their sub-second part: %v %v", back[1].ObservedAt, back[3].ObservedAt)
	}
}
