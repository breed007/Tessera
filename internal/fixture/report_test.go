package fixture

import (
	"strings"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/observation"
)

// The F2 leak test, run on a correction report (2.0 E7): the same identifiers
// in the evidence, operator annotations that quote them, and disagreements
// whose values quote them too. Nothing original may survive in the fixture,
// the corrections or the issue text. All values are synthetic.
func TestReportLeakSweep(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	const subjMAC = "00:00:5e:00:53:01"
	obs := leakSweepFixture().Replay(t0)
	manual := func(attr observation.Attribute, v string) {
		obs = append(obs, observation.Observation{
			ObservedAt: t0.Add(time.Hour), Source: observation.SourceManual,
			SubjectType: observation.SubjectMAC, Subject: subjMAC,
			Attribute: attr, Value: v, Confidence: 100,
		})
	}
	manual(observation.AttrDisplayName, "Zoë's printer by the vault")
	manual(observation.AttrNotes, "élodie-pc owner, smithfamily")
	manual(observation.AttrDeviceClass, "printer")
	manual(observation.AttrHostname, "élodie-pc")

	rep := NewReport("mac:"+subjMAC, obs, []Correction{
		{Attribute: "device_class", Operator: "printer", Tessera: "computer", Source: "inferred", Confidence: 40,
			Rules: []string{"port:smb", "hostname:pc"}},
		{Attribute: "hostname", Operator: "élodie-pc", Tessera: "vault", Source: "passive_dhcp", Confidence: 80},
		{Attribute: "model", Operator: "Widget 4K", Tessera: "Widget at 198.51.100.7 for vault.smithfamily.example", Source: "passive_mdns", Confidence: 70},
		{Attribute: "os_guess", Operator: "", Tessera: "Linux on İSTANBUL-TV", Source: "active_tcp", Confidence: 60},
	}, "2.0.0-test")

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

	// The operator's answer is the expectation, and the issue quotes the
	// same redacted names as the fixture.
	want := rep.Fixture.Expect.Hosts[0]
	if want["device_class"] != "printer" || want["model"] != "Widget 4K" || want["os_guess"] != "" {
		t.Errorf("expectation = %v, want the operator's values", want)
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
	for _, s := range []string{"| Device class | computer | inferred, confidence 40, rules port:smb, hostname:pc | printer |",
		"| Operating system |", "(cleared)", "2.0.0-test", rep.Name + ".json"} {
		if !strings.Contains(rep.Issue, s) {
			t.Errorf("issue text lacks %q:\n%s", s, rep.Issue)
		}
	}
	if rep.Name != "correction-printer" {
		t.Errorf("name = %q, want correction-printer", rep.Name)
	}
}

func TestCellEscapesTableSyntax(t *testing.T) {
	if got := cell("a|b\nc"); got != `a\|b c` {
		t.Errorf("cell = %q", got)
	}
	if got := cell(""); got != "(none)" {
		t.Errorf("empty cell = %q", got)
	}
}
